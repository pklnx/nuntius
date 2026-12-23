package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/pklnx/nuntius/internal/testwait"
)

// The release fixture: the repository's own .github/workflows/release.yml
// (#27 part 4b; part 4a had a copy of the planned shape here), in the
// tree testdata/repos/pass-27-release (its Dockerfile and the scripts its
// build job runs). TestReleaseWorkflow checks it is clean there;
// TestReleaseSurface runs each fail-27-* case on a copy with one change,
// so every red fixture is a change to the workflow that runs.

const (
	releaseFixtureDir = "testdata/repos/pass-27-release"
	releaseWorkflow   = "../../.github/workflows/release.yml"
)

func releaseFixture(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(releaseWorkflow)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestReleaseWorkflow: the repository's release.yml is clean in the
// fixture tree (make image-pins checks it in the repository itself).
func TestReleaseWorkflow(t *testing.T) {
	root := t.TempDir()
	copyTree(t, releaseFixtureDir, root)
	write(t, root, ".github/workflows/release.yml", releaseFixture(t))
	var out, errOut bytes.Buffer
	if code := run([]string{root}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d, want 0:\n%s%s", code, out.String(), errOut.String())
	}
}

// jobBlock returns the start and end of a job's block in the fixture.
var jobStart = regexp.MustCompile(`(?m)^  [a-z][a-z-]*:\n`)

func jobBlock(t *testing.T, wf, job string) (int, int) {
	t.Helper()
	start := strings.Index(wf, "\n  "+job+":\n")
	if start < 0 {
		t.Fatalf("no job %s in the fixture", job)
	}
	start++
	end := len(wf)
	if loc := jobStart.FindStringIndex(wf[start+1:]); loc != nil {
		end = start + 1 + loc[0]
	}
	return start, end
}

// mutation changes the fixture's release.yml.
type mutation func(t *testing.T, wf string) string

// inJob replaces old (which must occur in the job's block) by new, once.
func inJob(job, old, new string) mutation {
	return func(t *testing.T, wf string) string {
		s, e := jobBlock(t, wf, job)
		block := wf[s:e]
		if !strings.Contains(block, old) {
			t.Fatalf("job %s has no %q", job, old)
		}
		return wf[:s] + strings.Replace(block, old, new, 1) + wf[e:]
	}
}

// inWorkflow replaces old, which must occur exactly once, by new.
func inWorkflow(old, new string) mutation {
	return func(t *testing.T, wf string) string {
		if n := strings.Count(wf, old); n != 1 {
			t.Fatalf("%q occurs %d times in the fixture, want 1", old, n)
		}
		return strings.Replace(wf, old, new, 1)
	}
}

func dropJob(job string) mutation {
	return func(t *testing.T, wf string) string {
		s, e := jobBlock(t, wf, job)
		return wf[:s] + wf[e:]
	}
}

func appendText(text string) mutation {
	return func(_ *testing.T, wf string) string { return wf + text }
}

func unchanged(_ *testing.T, wf string) string { return wf }

const (
	pushOutputTrue  = "${{ matrix.image }}.output=type=image,push-by-digest=true,name-canonical=true,push=true\n"
	pushOutputFalse = "${{ matrix.image }}.output=type=image,push-by-digest=true,name-canonical=true,push=false\n"
	ociOutput       = "${{ matrix.image }}.output=type=oci,dest=pushed.tar\n"
	attestLine      = "${{ matrix.image }}.attest=type=provenance,mode=max\n"
	pushedStep      = "      - id: pushed\n"
	sha40           = "1111111111111111111111111111111111111111"

	// #75: the tags lines of push and push-rehearsal, the rehearsal's
	// registry service and its host-network builder.
	pushTagsLine      = "${{ matrix.image }}.tags=ghcr.io/pklnx/" + bakeRepoExpr + "\n"
	rehearsalTagsLine = "${{ matrix.image }}.tags=localhost:5000/pklnx/" + bakeRepoExpr + "\n"
	registryPorts     = "        ports: [\"127.0.0.1:5000:5000\"]\n"
	registryService   = "    services:\n      registry:\n        image: " + registryImage + "\n" + registryPorts
	bridgeDriverOpts  = "          driver-opts: image=" + buildkitImage + "\n"
	hostDriverOpts    = "          driver-opts: |\n            image=" + buildkitImage + "\n            network=host\n"
	jobEnvStart       = "    env:\n      BAKE_TARGET:"
)

// releaseListCheck is the release job's check that no release of the tag
// exists, a draft included (#72 review B, N1), through the REST list (#66
// D1).
const releaseListCheck = `          if ! found=$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases?per_page=100" --jq '.[] | select(.tag_name == "v'"$VERSION"'") | "\(.id) \(.draft)"'); then
            echo "::error::could not list the releases to check for v$VERSION"
            exit 1
          fi
          if [ -n "$found" ]; then
            echo "::error::a release v$VERSION exists (id and draft: $found); delete it if it is a leftover, then run again"
            exit 1
          fi
`

// buildxConfig is CI's buildkitd-config-inline input as a workflow
// writes it (a block scalar).
const buildxConfig = "          buildkitd-config-inline: |\n            [registry.\"docker.io\"]\n              mirrors = [\"mirror.gcr.io\"]\n"

// buildxWorkflow is a workflow other than release.yml with one
// setup-buildx step with exactly CI's inputs (#66 D3) and the given
// extra inputs.
func buildxWorkflow(extra string) string {
	return buildxWorkflowWith("          driver-opts: image=" + buildkitImage + "\n" + buildxConfig + extra)
}

// buildxWorkflowWith is that workflow with exactly the given inputs.
func buildxWorkflowWith(with string) string {
	return "permissions:\n  contents: read\njobs:\n  x:\n    runs-on: ubuntu-24.04\n    steps:\n" +
		"      - uses: docker/setup-buildx-action@f87e5991a6d7451dcb8d9637bfbc97413f497069 # v4.4.1\n        with:\n" + with
}

// otherWorkflow is a workflow other than release.yml with one job x: its
// env (a YAML block at job level, "" for none) and its steps.
func otherWorkflow(wfEnv, jobEnv, steps string) string {
	return wfEnv + "permissions:\n  contents: read\njobs:\n  x:\n    runs-on: ubuntu-24.04\n" + jobEnv + "    steps:\n" + steps
}

// d3Finding is the start of the D3 finding for other.yml's step 1.
const d3Finding = "other.yml:4: job x: step 1: docker/setup-buildx-action outside release.yml has exactly CI's inputs"

// d2Runs is the D2 finding's tail for a command a step runs.
const d2Runs = ": a job uses only the builder docker/setup-buildx-action started; no step creates or selects another builder or Docker context (#66 D2)"

// runStep is a run step inserted before the -verify-pushed step.
func runStepBefore(job, run string) mutation {
	return inJob(job, pushedStep, "      - run: "+run+"\n"+pushedStep)
}

// recordUploadLine is a bake job's build record switch (#15).
const recordUploadLine = "      DOCKER_BUILD_RECORD_UPLOAD: \"false\"\n"

// releaseCase is one red fixture: a change to pass-27-release (its
// release.yml and other files of the tree) with the findings it must
// give: every fragment in want, and exactly that many findings.
type releaseCase struct {
	name   string
	mutate mutation
	extra  map[string]string // other files of the tree
	want   []string
}

// releaseCases are the red fixtures of rule 7 (test 18), one change each
// to pass-27-release. The plan point is in the name.
var releaseCases = []releaseCase{
	// P1: the exemption is the exact path.
	{"fail-27-p1-release-yaml", unchanged, map[string]string{".github/workflows/release.yaml": "permissions:\n  packages: write\njobs: {}\n"},
		[]string{"release.yaml:1: workflow grants packages: write"}},
	{"fail-27-p1-capital-release", unchanged, map[string]string{".github/workflows/Release.yml": "permissions:\n  packages: write\njobs: {}\n"},
		[]string{"Release.yml:1: workflow grants packages: write"}},
	// P2: the exact job set and permissions.
	// #77: a job outside the policy also runs in both modes (principle A);
	// a need of a missing job names no job.
	{"fail-27-p2-extra-job", appendText("\n  push2:\n    runs-on: ubuntu-24.04\n    permissions:\n      packages: write\n    steps:\n      - run: echo\n"),
		nil, []string{"job push2 is not in the release policy", dryRunGives + "extra push2 (#77)", realRunGives + "extra push2 (#77)"}},
	{"fail-27-p2-missing-job", dropJob("attest-assets"), nil, []string{"job attest-assets of the release policy is missing",
		`job release: needs "attest-assets", which is not a job of release.yml (#77)`}},
	{"fail-27-p2-reusable-job", appendText("\n  x:\n    permissions:\n      packages: write\n    uses: ./.github/workflows/x.yml\n"),
		nil, []string{"job x is not in the release policy", dryRunGives + "extra x (#77)", realRunGives + "extra x (#77)"}},
	{"fail-27-p2-job-uses", inJob("bundle", "    permissions:\n", "    uses: ./.github/workflows/x.yml\n    permissions:\n"),
		nil, []string{"job bundle: uses is not allowed: a job of release.yml calls no reusable workflow"}},
	{"fail-27-p2-build-packages-write", inJob("build", "      contents: read\n", "      contents: read\n      packages: write\n"),
		nil, []string{"job build: permissions must be exactly map[contents:read]"}},
	{"fail-27-p2-push-id-token", inJob("push", "      packages: write\n", "      packages: write\n      id-token: write\n"),
		nil, []string{"job push: permissions must be exactly map[contents:read packages:write]"}},
	{"fail-27-p2-top-level-permissions", inWorkflow("permissions: {}\n", "permissions:\n  contents: read\n"),
		nil, []string{"the top-level permissions must be exactly {}"}},
	// P3: pushes only through the checked bake step, by digest.
	{"fail-27-p3-output-name", inJob("push", pushOutputTrue, strings.TrimSuffix(pushOutputTrue, "\n")+",name=ghcr.io/pklnx/nuntius-postfix\n"),
		nil, []string{"job push: BAKE_SET line \"${{ matrix.image }}.output=type=image,push-by-digest=true,name-canonical=true,push=true,name=", "job push: BAKE_SET lacks the line \"${{ matrix.image }}.output=type=image"}},
	{"fail-27-p3-bake-push-input", inJob("push", "          set: ${{ env.BAKE_SET }}\n", "          set: ${{ env.BAKE_SET }}\n          push: true\n"),
		nil, []string{"job push: step 8 must be exactly uses docker/bake-action"}},
	{"fail-27-p3-second-bake", inJob("push", pushedStep, "      - uses: docker/bake-action@59cb1203cd42bcefd40a1b6d73b589e48c86040e # v7.5.0\n        with:\n          source: .\n"+pushedStep),
		nil, []string{"job push has 11 steps", "job push: a second docker/bake-action step", "job push: docker/bake-action targets must be", "job push: the docker/bake-action step needs id: build", "job push: the step right before docker/bake-action must be exactly"}},
	{"fail-27-p3-third-output", inJob("push", attestLine, attestLine+"        ${{ matrix.image }}.output=type=registry,name=ghcr.io/pklnx/nuntius-postfix:latest\n"),
		nil, []string{"job push: BAKE_SET line \"${{ matrix.image }}.output=type=registry"}},
	{"fail-27-p3-attest-sbom", inJob("push", attestLine, "${{ matrix.image }}.attest=type=sbom\n"),
		nil, []string{"BAKE_SET line \"${{ matrix.image }}.attest=type=sbom\" is not in the release policy", "BAKE_SET lacks the line \"${{ matrix.image }}.attest=type=provenance,mode=max\""}},
	{"fail-27-p3-attest-generator", inJob("push", attestLine, "${{ matrix.image }}.attest=type=provenance,mode=max,generator=docker.io/attacker/gen:latest\n"),
		nil, []string{"generator=docker.io/attacker/gen:latest\" is not in the release policy", "BAKE_SET lacks the line \"${{ matrix.image }}.attest=type=provenance,mode=max\""}},
	{"fail-27-p3-oci-dest-parent", inJob("push", ociOutput, "${{ matrix.image }}.output=type=oci,dest=../x.tar\n"),
		nil, []string{"dest=../x.tar\" is not in the release policy", "BAKE_SET lacks the line \"${{ matrix.image }}.output=type=oci,dest=pushed.tar\""}},
	{"fail-27-p3-oci-dest-subdir", inJob("push", ociOutput, "${{ matrix.image }}.output=type=oci,dest=out/pushed.tar\n"),
		nil, []string{"dest=out/pushed.tar\" is not in the release policy", "BAKE_SET lacks the line \"${{ matrix.image }}.output=type=oci,dest=pushed.tar\""}},
	{"fail-27-p3-runner-temp", inJob("push", ociOutput, "${{ matrix.image }}.output=type=oci,dest=${{ runner.temp }}/pushed.tar\n"),
		nil, []string{"dest=${{ runner.temp }}/pushed.tar\" is not in the release policy", "BAKE_SET lacks the line", "env BAKE_SET reads runner.temp"}},
	{"fail-27-p3-docker-push-after-verify", inJob("push", "      - uses: actions/upload-artifact", "      - run: docker push ghcr.io/pklnx/nuntius-postfix:0.1.0\n      - uses: actions/upload-artifact"),
		nil, []string{"job push has 11 steps", "step 10 runs a text that is not one of this job's lines", "step 10 runs docker push: an image leaves a job with packages: write only through", "step 10 pushes ghcr.io/pklnx/nuntius-postfix:0.1.0 by a name it did not tag", "step 10 tests, saves, pushes or tags the image; the step right before must be"}},
	{"fail-27-p3-imagetools-in-index", inJob("index", "      - id: index\n", "      - run: docker buildx imagetools create -t ghcr.io/pklnx/nuntius:0.1.0 ghcr.io/pklnx/nuntius@sha256:"+strings.Repeat("a", 64)+"\n      - id: index\n"),
		nil, []string{"job index has 7 steps", "step 6 runs a text that is not one of this job's lines", "step 6 runs buildx imagetools create: an image leaves"}},
	// P4: exact lines, nothing resolved.
	{"fail-27-p4-stdbuf", runStepBefore("push", "stdbuf -oL make publish"), nil, []string{"job push has 11 steps", "step 9 runs a text that is not one of this job's lines; nothing is resolved, the text must equal a line exactly (P4): \"stdbuf -oL make publish\""}},
	{"fail-27-p4-setsid", runStepBefore("push", "setsid make publish"), nil, []string{"job push has 11 steps", "(P4): \"setsid make publish\""}},
	{"fail-27-p4-find-exec", runStepBefore("push", `find . -maxdepth 0 -exec make publish \;`), nil, []string{"job push has 11 steps", "(P4): \"find . -maxdepth 0 -exec make publish \\\\;\""}},
	{"fail-27-p4-git-alias", runStepBefore("push", `git -c alias.p='!make publish' p`), nil, []string{"job push has 11 steps", "(P4): \"git -c alias.p='!make publish' p\""}},
	{"fail-27-p4-alias", runStepBefore("push", "shopt -s expand_aliases; alias p=make; p publish"), nil, []string{"job push has 11 steps", "(P4): \"shopt -s expand_aliases; alias p=make; p publish\""}},
	{"fail-27-p4-release-bundle-in-push", runStepBefore("push", "bash scripts/release-bundle.sh"), nil, []string{"job push has 11 steps", "(P4): \"bash scripts/release-bundle.sh\"", "it runs scripts/release-bundle.sh, which the check cannot resolve"}},
	{"fail-27-p4-mirror-in-push", runStepBefore("push", "sh scripts/ci-docker-mirror.sh"), nil, []string{"job push has 11 steps", "(P4): \"sh scripts/ci-docker-mirror.sh\""}},
	{"fail-27-p4-make-in-index", inJob("index", "      - id: index\n", "      - run: make images\n      - id: index\n"), nil, []string{"job index has 7 steps", "(P4): \"make images\""}},
	{"fail-27-p4-go-run-other", runStepBefore("push", "GOENV=off GOFLAGS=-mod=readonly GOWORK=off go run ./tools/other"), nil, []string{"job push has 11 steps", "go run ./tools/other\""}},
	{"fail-27-p4-check-line-suffix", inJob("push", `-build-set "$BAKE_SET"`+"\n", `-build-set "$BAKE_SET"; make publish`+"\n"),
		nil, []string{"step 7 runs a text that is not one of this job's lines", "the step right before docker/bake-action must be exactly",
			"job push: the step `run: " + lineEpoch + "` is required before the check step", "job push: step 7: it runs make, but the check finds no Makefile"}},
	{"fail-27-p4-verify-pushed-env", inJob("push", "          BAKE_METADATA: ${{ steps.build.outputs.metadata }}\n", "          BAKE_METADATA: ${{ steps.build.outputs.metadata }}\n          GOFLAGS: -toolexec=x\n"),
		nil, []string{"job push: step 9 must be exactly run: " + lineVerifyPushed}},
	// P5: no shell function, eval, -c, source or xargs (by construction,
	// with their own messages).
	{"fail-27-p5-forwarding-function", runStepBefore("push", `retry() { "$@"; }; retry make publish`), nil, []string{"job push has 11 steps", "step 9 runs a text that is not one of this job's lines", "step 9 defines a shell function: a job with packages: write defines no shell function (P5)"}},
	{"fail-27-p5-eval", runStepBefore("push", `eval "$X"`), nil, []string{"job push has 11 steps", "step 9 runs a text that is not one of this job's lines", "step 9 runs eval: a job with packages: write runs no eval, sh -c, source or xargs (P5)", "step 9: it runs $X, which the check cannot resolve"}},
	{"fail-27-p5-xargs", runStepBefore("push", "xargs make publish"), nil, []string{"job push has 11 steps", "step 9 runs a text that is not one of this job's lines", "step 9 runs xargs: a job with packages: write runs no eval"}},
	{"fail-27-p5-sh-c", inJob("index", "      - id: index\n", "      - run: sh -c make\n      - id: index\n"), nil, []string{"job index has 7 steps", "step 6 runs a text that is not one of this job's lines", "step 6 runs sh -c: a job with packages: write runs no eval, sh -c, source or xargs (P5)"}},
	// P6: needs and if exactly.
	// #77: the condition still reads needs.attest, no longer a direct need.
	{"fail-27-p6-release-needs", inJob("release", "    needs: [version, bundle, attest, attest-assets]\n", "    needs: [version, bundle, attest-assets]\n"), nil, []string{"job release: needs must be exactly [version bundle attest attest-assets]",
		"job release: rule 7 cannot evaluate its if (attest is not a direct need"}},
	// #77: without its if, push runs in a dry run too.
	{"fail-27-p6-push-if", inJob("push", "    if: ${{ !inputs.dry_run }}\n", ""), nil, []string{"job push: if must be exactly ${{ !inputs.dry_run }}", dryRunGives + "extra push (#77)"}},
	{"fail-27-p6-bundle-if", inJob("bundle", "(inputs.dry_run && needs.push-rehearsal.result == 'success') || ", ""), nil, []string{"job bundle: if must be exactly " + pinnedReleaseConds["bundle"] + " (P6, #77): its ancestor push-rehearsal is skipped in a real run",
		dryRunGives + "missing bundle (#77)"}},
	// P7: no continue-on-error, container, services, env; no repository
	// code in release, attest and attest-assets.
	{"fail-27-p7-continue-on-error", inJob("push", pushedStep, pushedStep+"        continue-on-error: true\n"), nil, []string{"job push: step 9 has continue-on-error: a failed step must stop the release (P7)", "job push: step 9 has continue-on-error: a step of this job has no if"}},
	{"fail-27-p7-checkout-in-release", inJob("release", "    steps:\n", "    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n"), nil,
		[]string{"job release: step 1 checks out the repository", "job release: step 1 uses actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1, which is not one of this job's actions", "job release has 6 steps; the release policy has exactly 5"}},
	{"fail-27-p7-script-in-attest", inJob("attest-assets", "        run: sha256sum -c SHA256SUMS\n", "        run: sh scripts/release-sources.sh\n"), nil,
		[]string{"job attest-assets: step 2 runs repository or dependency code (scripts/)", "job attest-assets: step 2 runs a text that is not one of this job's lines"}},
	{"fail-27-p7-workflow-env", inWorkflow("permissions: {}\n", "permissions: {}\nenv:\n  X: y\n"), nil, []string{"release.yml has no workflow env",
		"job build: workflow env X is not allowed", "job push-rehearsal: workflow env X is not allowed", "job push: workflow env X is not allowed", "job push-arm64: workflow env X is not allowed"}},
	// P8: trigger, inputs, run texts, VERSION.
	{"fail-27-p8-on-push", inWorkflow("on:\n  workflow_dispatch:\n", "on:\n  push:\n  workflow_dispatch:\n"), nil, []string{"on: must be exactly workflow_dispatch"}},
	{"fail-27-p8-workflow-call", inWorkflow("on:\n  workflow_dispatch:\n", "on:\n  workflow_call:\n  workflow_dispatch:\n"), nil, []string{"on: must be exactly workflow_dispatch"}},
	{"fail-27-p8-dry-run-default", inWorkflow("        type: boolean\n        default: true\n", "        type: boolean\n        default: false\n"), nil, []string{"input dry_run must be type boolean with default true"}},
	{"fail-27-p8-input-in-run", inJob("version", `sh scripts/version-policy.sh "$last" "$INPUT" <"$prs"`, `sh scripts/version-policy.sh "$last" "${{ inputs.version }}" <"$prs"`), nil, []string{"job version: step 4 has ${{ }} in its run text"}},
	{"fail-27-p8-version-from-event", inJob("build", "      VERSION: ${{ needs.version.outputs.version }}\n", "      VERSION: ${{ github.event.inputs.version }}\n"), nil, []string{"job build: env VERSION must be exactly", "job build: job env VERSION must be exactly"}},
	{"fail-27-p8-step-version", inJob("bundle", "          VERSION: ${{ needs.version.outputs.version }}\n", "          VERSION: ${{ inputs.version }}\n"), nil, []string{"release.yml: job bundle step 6 env VERSION must be exactly"}},
	// P9: exact actions; push and push-rehearsal step for step.
	{"fail-27-p9-other-action-in-index", inJob("index", "      - id: index\n", "      - uses: other/push@"+sha40+"\n      - id: index\n"), nil, []string{"job index has 7 steps", "step 6 uses other/push@" + sha40 + ", which is not one of this job's actions"}},
	{"fail-27-p9-login-action", inJob("push", pushedStep, "      - uses: docker/login-action@"+sha40+"\n"+pushedStep), nil, []string{"job push has 11 steps", "uses docker/login-action@" + sha40 + ", which is not one of this job's actions"}},
	{"fail-27-p9-github-script", inJob("push", pushedStep, "      - uses: actions/github-script@"+sha40+"\n"+pushedStep), nil, []string{"job push has 11 steps", "uses actions/github-script@" + sha40 + ", which is not one of this job's actions"}},
	{"fail-27-p9-twin-extra-step", runStepBefore("push-rehearsal", "echo rehearsal only"), nil, []string{"job push-rehearsal has 10 steps; the release policy has exactly 9", "(P4): \"echo rehearsal only\""}},
	// #75: the twin pushes too (push=false never enters BuildKit's push
	// path); this case was fail-27-p9-twin-push-true before.
	{"fail-75-rehearsal-push-false", inJob("push-rehearsal", pushOutputTrue, pushOutputFalse), nil, []string{"job push-rehearsal: BAKE_SET line \"${{ matrix.image }}.output=type=image,push-by-digest=true,name-canonical=true,push=false\" is not in the release policy", "job push-rehearsal: BAKE_SET lacks the line \"${{ matrix.image }}.output=type=image,push-by-digest=true,name-canonical=true,push=true\""}},
	{"fail-27-p9-unpinned-action", inJob("push", "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2", "actions/upload-artifact@v7"), nil, []string{"step 10 uses actions/upload-artifact@v7, which is not one of this job's actions (P9"}},
	{"fail-27-p9-upload-pushed-tar", inJob("push", "          path: ${{ runner.temp }}/digest/\n", "          path: pushed.tar\n"), nil, []string{"job push: step 10 must be exactly uses actions/upload-artifact"}},
	// B1 M3: SOURCE_DATE_EPOCH is required.
	{"fail-27-epoch-missing", inJob("push", "        run: echo \"SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)\" >>\"$GITHUB_ENV\"\n", "        run: echo no epoch\n"),
		nil, []string{"job push: the step `run: " + lineEpoch + "` is required", "step 5 runs a text that is not one of this job's lines"}},
	{"fail-27-epoch-missing-build", inJob("build", "        run: echo \"SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)\" >>\"$GITHUB_ENV\"\n", "        run: echo no epoch\n"),
		nil, []string{"job build: the step `run: " + lineEpoch + "` is required"}},
	// Revision 4: latest moves only in a real release, after the release.
	// #77: without its if, latest gets the implicit success() over its
	// ancestors, push-rehearsal among them, and never runs.
	{"fail-27-latest-dry", inJob("latest", "    if: "+pinnedReleaseConds["latest"]+"\n", ""), nil, []string{"job latest: if must be exactly " + pinnedReleaseConds["latest"],
		realRunGives + "missing latest (#77)"}},
	{"fail-27-latest-elsewhere", inJob("index", "      - id: index\n", "      - env:\n          VERSION: ${{ needs.version.outputs.version }}\n          INDEX_DIGESTS: x\n        run: "+lineMoveLatest+"\n      - id: index\n"),
		nil, []string{"job index has 7 steps", "step 6 runs a text that is not one of this job's lines"}},
	{"fail-27-latest-in-rehearsal", runStepBefore("push-rehearsal", lineMoveLatest), nil, []string{"job push-rehearsal has 10 steps", "-move-latest\""}},
	{"fail-27-other-tag", inJob("latest", "      - env:\n", "      - run: docker buildx imagetools create -t ghcr.io/pklnx/nuntius:0.1 ghcr.io/pklnx/nuntius:0.1.0\n      - env:\n"),
		nil, []string{"job latest has 6 steps", "step 5 runs a text that is not one of this job's lines", "step 5 runs buildx imagetools create"}},
	{"fail-27-latest-needs", inJob("latest", "    needs: [version, index, release]\n", "    needs: [version, index]\n"), nil, []string{"job latest: needs must be exactly [version index release]",
		"job latest: rule 7 cannot evaluate its if (release is not a direct need"}},
	// Round 2 of #71. Review B, B1: setup-go's cache stays off.
	{"fail-27-setup-go-cache", inJob("push", "          cache: false\n", ""), nil, []string{"job push: step 2 must be exactly uses actions/setup-go@" + actionPins["actions/setup-go"]}},
	{"fail-27-setup-go-cache-build", inJob("build", "          cache: false\n", ""), nil, []string{"job build: step 2 uses actions/setup-go without cache: false"}},
	// Review A, B1: an env given as one expression.
	{"fail-27-p4-env-expression", inJob("push", "      - name: Commit time\n", "      - name: Commit time\n        env: ${{ fromJSON('{\"BASH_ENV\":\"scripts/image-test.sh\"}') }}\n"),
		nil, []string{"job push: step 5: env is not a mapping", "job push: step 5 must be exactly run: " + lineEpoch}},
	{"fail-27-p7-env-expression", inJob("release", "        working-directory: dist\n        run: sha256sum -c SHA256SUMS\n", "        working-directory: dist\n        env: ${{ fromJSON('{\"BASH_ENV\":\"x\"}') }}\n        run: sha256sum -c SHA256SUMS\n"),
		nil, []string{"job release: step 2: env is not a mapping", "job release: step 2 must be exactly run: sha256sum -c SHA256SUMS"}},
	{"fail-27-bake-env-expression", inJob("build", "    env:\n      BAKE_TARGET: ${{ matrix.image }}\n      PLATFORM: linux/${{ matrix.arch }}\n      VERSION: ${{ needs.version.outputs.version }}\n", "    env: ${{ fromJSON('{}') }}\n    x-env:\n      BAKE_TARGET: ${{ matrix.image }}\n      PLATFORM: linux/${{ matrix.arch }}\n      VERSION: ${{ needs.version.outputs.version }}\n"),
		nil, []string{"job build: the job env is not a mapping (${{ fromJSON('{}') }})", "job build: the job env is not a mapping\n", "job build: key x-env is not in the release policy"}},
	// #15: every bake job sets DOCKER_BUILD_RECORD_UPLOAD to exactly the
	// literal string "false" in its job env (rule 7 and rule 5 both).
	{"fail-15-record-upload-missing", inJob("build", recordUploadLine, ""),
		nil, []string{"job build: env DOCKER_BUILD_RECORD_UPLOAD must be exactly false, got <nil>", "job build: a job that builds with bake sets DOCKER_BUILD_RECORD_UPLOAD"}},
	{"fail-15-record-upload-true", inJob("push", recordUploadLine, "      DOCKER_BUILD_RECORD_UPLOAD: \"true\"\n"),
		nil, []string{"job push: env DOCKER_BUILD_RECORD_UPLOAD must be exactly false, got true", "job push: job env DOCKER_BUILD_RECORD_UPLOAD must be exactly the string \"false\" (#15), got true"}},
	{"fail-15-record-upload-expression", inJob("push-rehearsal", recordUploadLine, "      DOCKER_BUILD_RECORD_UPLOAD: ${{ 'false' }}\n"),
		nil, []string{"job push-rehearsal: env DOCKER_BUILD_RECORD_UPLOAD must be exactly false, got ${{ 'false' }}", "job push-rehearsal: job env DOCKER_BUILD_RECORD_UPLOAD must be exactly the string \"false\" (#15), got ${{ 'false' }}"}},
	{"fail-15-record-upload-bool", inJob("push-arm64", recordUploadLine, "      DOCKER_BUILD_RECORD_UPLOAD: false\n"),
		nil, []string{"job push-arm64: env DOCKER_BUILD_RECORD_UPLOAD must be exactly false, got false", "job push-arm64: job env DOCKER_BUILD_RECORD_UPLOAD must be exactly the string \"false\" (#15), got false"}},
	{"fail-15-record-upload-step-env", func(t *testing.T, wf string) string {
		wf = inJob("push", recordUploadLine, "")(t, wf)
		return inJob("push", "          set: ${{ env.BAKE_SET }}\n", "          set: ${{ env.BAKE_SET }}\n        env:\n          DOCKER_BUILD_RECORD_UPLOAD: \"false\"\n")(t, wf)
	}, nil, []string{"job push: env DOCKER_BUILD_RECORD_UPLOAD must be exactly false, got <nil>", "job push: a job that builds with bake sets DOCKER_BUILD_RECORD_UPLOAD",
		"job push: step 8 must be exactly uses docker/bake-action", "job push: the docker/bake-action step has its own env"}},
	// Review A, B2: the syft rule matches a command that runs syft.
	{"fail-27-syft-version", inJob("build", "syft@v1.57.1 scan", "syft@latest scan"), nil, []string{"job build: step 14 runs syft other than as"}},
	{"fail-27-syft-binary", inJob("build", "        run: go run github.com/anchore/syft/cmd/syft@v1.57.1 scan", "        run: syft scan"), nil, []string{"job build: step 14 runs syft other than as"}},
	// Review A, B3: the release modes and the login only in the exact jobs.
	{"fail-27-latest-in-bundle", inJob("bundle", "      - uses: actions/upload-artifact", "      - env:\n          VERSION: ${{ needs.version.outputs.version }}\n          INDEX_DIGESTS: ${{ needs.index.outputs.digests }}\n        run: "+lineMoveLatest+"\n      - uses: actions/upload-artifact"),
		nil, []string{"job bundle: step 10 runs -move-latest: the release modes run only in push, push-arm64, push-rehearsal, index and latest"}},
	{"fail-27-verify-pushed-in-build", inJob("build", "      - name: SBOM\n", "      - run: "+lineVerifyPushed+"\n      - name: SBOM\n"), nil, []string{"job build: step 14 runs -verify-pushed: the release modes run only in"}},
	{"fail-27-login-in-bundle", inJob("bundle", "      - uses: actions/upload-artifact", "      - env:\n          TOKEN: ${{ secrets.GITHUB_TOKEN }}\n        run: "+lineLogin+"\n      - uses: actions/upload-artifact"),
		nil, []string{"job bundle: step 10 runs docker login: only push, push-arm64, index and latest log in to GHCR"}},
	// Review B, N1: the policy's pin, not any commit of the action.
	{"fail-27-p9-other-pin", inJob("push", "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", "actions/checkout@"+sha40), nil, []string{"job push: step 1 uses actions/checkout at " + sha40 + ", not at the policy's pin"}},
	// Revision 5 (B6): the concurrency that serialises the moves.
	{"fail-27-concurrency-missing", inWorkflow("concurrency:\n  group: release\n  cancel-in-progress: false\n", ""), nil, []string{"the workflow-level concurrency must be exactly {group: release, cancel-in-progress: false}"}},
	{"fail-27-concurrency-cancel", inWorkflow("  cancel-in-progress: false\n", "  cancel-in-progress: true\n"), nil, []string{"the workflow-level concurrency must be exactly"}},
	{"fail-27-concurrency-group", inWorkflow("  group: release\n", "  group: release-${{ github.run_id }}\n"), nil, []string{"the workflow-level concurrency must be exactly"}},
	{"fail-27-concurrency-job", inJob("latest", "    permissions:\n", "    concurrency: latest\n    permissions:\n"), nil, []string{"job latest: concurrency is not allowed: only the workflow-level concurrency group release serialises the runs (B6)"}},
	// #27 part 4b, #71 review B N2: attest, attest-assets and release have
	// exact steps.
	{"fail-27-4b-release-curl-sh", inJob("release", `"${start[@]}" ./*`+"\n", `"${start[@]}" ./*`+"\n          curl -sSf https://example.org/install | sh\n"),
		nil, []string{"job release: step 4 runs a text that is not one of this job's lines"}},
	{"fail-27-4b-attest-third-party", inJob("attest", "      - name: Checksum\n", "      - uses: other/sign@"+sha40+"\n      - name: Checksum\n"),
		nil, []string{"job attest: step 3 uses other/sign@" + sha40 + ", which is not one of this job's actions", "job attest has 23 steps; the release policy has exactly 22"}},
	{"fail-27-4b-attest-assets-github-env", inJob("attest-assets", "      - uses: actions/attest@", "      - run: echo \"BASH_ENV=$PWD/x\" >>\"$GITHUB_ENV\"\n      - uses: actions/attest@"),
		nil, []string{"job attest-assets: step 3 runs a text that is not one of this job's lines", "job attest-assets has 4 steps; the release policy has exactly 3"}},
	{"fail-27-4b-release-nuntius", inJob("release", "      - name: Create the tag\n", "      - run: ./nuntius/nuntius migrate\n      - name: Create the tag\n"),
		nil, []string{"job release: step 3 runs a repository-relative command", "job release: step 3 runs a text that is not one of this job's lines", "job release has 6 steps"}},
	{"fail-27-4b-sbom-subject", inJob("attest", "subject-digest: ${{ steps.subjects.outputs.postfix-amd64 }}", "subject-digest: ${{ steps.subjects.outputs.postfix }}"),
		nil, []string{"job attest: step 9 must be exactly uses actions/attest@" + actionPins["actions/attest"]}},
	{"fail-27-4b-notes-start-tag", inJob("release", `--generate-notes "${start[@]}"`, `--generate-notes --notes-start-tag "$BASE"`),
		nil, []string{"job release: step 4 runs a text that is not one of this job's lines"}},
	{"fail-27-4b-cleanup-if", inJob("release", "        if: (failure() || cancelled()) && steps.tag.outcome == 'success'\n", "        if: failure()\n"),
		nil, []string{`, if "(failure() || cancelled()) && steps.tag.outcome == 'success'"): if "failure()", want "(failure() || cancelled()) && steps.tag.outcome == 'success'"`}},
	{"fail-27-4b-attest-push-to-registry", inJob("attest-assets", "          subject-path: dist/*\n", "          subject-path: dist/*\n          push-to-registry: true\n"),
		nil, []string{"job attest-assets: step 3 must be exactly uses actions/attest@"}},
	// #71 delta reviews A N1, B D2: a release mode in any spelling.
	{"fail-27-4b-mode-equals", inJob("bundle", "      - uses: actions/upload-artifact", "      - run: GOENV=off GOFLAGS=-mod=readonly GOWORK=off go run ./tools/check-image-pins -move-latest=true\n      - uses: actions/upload-artifact"),
		nil, []string{"job bundle: step 10 runs -move-latest: the release modes run only in"}},
	{"fail-27-4b-mode-bash-c", inJob("version", "      - name: Images\n", "      - run: bash -c 'go run ./tools/check-image-pins -publish-index=1'\n      - name: Images\n"),
		nil, []string{"job version: step 6 runs -publish-index: the release modes run only in"}},
	{"fail-27-4b-mode-quoted", inJob("build", "      - name: SBOM\n", "      - run: go run ./tools/check-image-pins \"-verify-\"pushed\n      - name: SBOM\n"),
		nil, []string{"job build: step 14 runs -verify-pushed: the release modes run only in"}},
	{"fail-27-4b-login-bash-c", inJob("bundle", "      - uses: actions/upload-artifact", "      - run: bash -c 'echo \"$T\" | docker login ghcr.io -u x --password-stdin'\n      - uses: actions/upload-artifact"),
		nil, []string{"job bundle: step 10 runs docker login: only push, push-arm64, index and latest log in to GHCR"}},
	// #71 delta review A N2: no other syft, no other container.
	{"fail-27-4b-docker-run-syft", inJob("build", "      - name: SBOM\n", "      - run: docker run --rm anchore/syft:latest scan \"docker-archive:$RUNNER_TEMP/image.tar\"\n      - name: SBOM\n"),
		nil, []string{"job build: step 14 runs a container (docker run): in release.yml only the build row's package-list line does"}},
	{"fail-27-4b-docker-run-unpinned", inJob("version", "      - name: Images\n", "      - run: docker run --rm alpine:latest true\n      - name: Images\n"),
		nil, []string{"job version: step 6 runs a container (docker run)"}},
	{"fail-27-4b-podman-container-run", inJob("bundle", "      - uses: actions/upload-artifact", "      - run: podman container run --rm docker.io/library/busybox true\n      - uses: actions/upload-artifact"),
		nil, []string{"job bundle: step 10 runs a container (podman run)"}},
	{"fail-27-4b-sbom-action", inJob("build", "      - name: SBOM\n", "      - uses: anchore/sbom-action@"+sha40+"\n      - name: SBOM\n"),
		nil, []string{"job build: step 14 uses anchore/sbom-action@" + sha40 + ": syft runs only as"}},
	{"fail-27-4b-docker-uses", inJob("bundle", "      - uses: actions/upload-artifact", "      - uses: docker://anchore/syft:latest\n      - uses: actions/upload-artifact"),
		nil, []string{"job bundle: step 10 uses docker://anchore/syft:latest: a step of release.yml runs no image"}},
	// #71 delta reviews A N3, B D1: action names without case; no cache.
	{"fail-27-4b-setup-go-case", inJob("build", "uses: actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7.1.0\n        with:\n          go-version-file: go.mod\n          cache: false\n",
		"uses: Actions/Setup-Go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7.1.0\n        with:\n          go-version-file: go.mod\n"),
		nil, []string{"job build: step 2 uses actions/setup-go without cache: false"}},
	{"fail-27-4b-actions-cache", inJob("build", "      - name: Commit time\n", "      - uses: actions/cache@"+sha40+"\n        with:\n          path: ~/go/pkg/mod\n          key: go\n      - name: Commit time\n"),
		nil, []string{"job build: step 5 uses actions/cache@" + sha40 + ": release.yml restores and saves no cache"}},
	{"fail-27-4b-actions-cache-restore-case", inJob("bundle", "      - uses: actions/upload-artifact", "      - uses: Actions/Cache/restore@"+sha40+"\n        with:\n          path: ~/go/pkg/mod\n          key: go\n      - uses: actions/upload-artifact"),
		nil, []string{"job bundle: step 10 uses Actions/Cache/restore@" + sha40 + ": release.yml restores and saves no cache"}},
	// #71 delta review B, D3: a string "false" reads apart from false.
	{"fail-27-4b-setup-go-cache-string", inJob("index", "          cache: false\n", "          cache: \"false\"\n"),
		nil, []string{`job index: step 2 must be exactly uses actions/setup-go@` + actionPins["actions/setup-go"] + ` with map[string]interface {}{"cache":false, "go-version-file":"go.mod"}: with map[string]interface {}{"cache":"false", "go-version-file":"go.mod"}`}},
	// #71 review B, N6: the BuildKit image is pinned, in release.yml and
	// in every other workflow.
	{"fail-27-4b-buildx-floating", inJob("build", "          driver-opts: image="+buildkitImage+"\n", ""),
		nil, []string{"job build: step 4 uses docker/setup-buildx-action with", "job build: step 4: docker/setup-buildx-action starts BuildKit from the floating moby/buildkit:buildx-stable-1"}},
	{"fail-27-4b-buildx-unpinned", inJob("push", "          driver-opts: image="+buildkitImage+"\n", "          driver-opts: image=moby/buildkit:latest\n"),
		nil, []string{"job push: step 3 must be exactly uses docker/setup-buildx-action@", `job push: step 3: BuildKit image (driver-opts) "moby/buildkit:latest" is not pinned`}},
	// #72 round 2. Review A, B1: release uploads every file SHA256SUMS
	// lists (all of dist), not a list that leaves notes.md out.
	{"fail-27-4b-release-asset-list", inJob("release", `"${start[@]}" ./*`+"\n", `"${start[@]}" \`+"\n            \"nuntius-$VERSION.tar.gz\" sbom-*.spdx.json sources.json SOURCES.md SHA256SUMS\n"),
		nil, []string{"job release: step 4 runs a text that is not one of this job's lines"}},
	// Review B, N1: the tag step refuses any existing release, a draft
	// included, so the cleanup only ever finds this run's draft.
	{"fail-27-4b-tag-no-release-check", inJob("release", releaseListCheck, ""),
		nil, []string{"job release: step 3 runs a text that is not one of this job's lines"}},
	// Review B, N2: setup-buildx takes no other input, in any workflow.
	// #66 D3: outside release.yml its inputs are also exactly CI's, so
	// each of these has the D3 finding too.
	{"fail-27-4b-ci-buildx-append", unchanged, map[string]string{".github/workflows/other.yml": buildxWorkflow("          append: |\n            - endpoint: tcp://192.0.2.1:1234\n              driver-opts: image=moby/buildkit:latest\n")},
		[]string{"other.yml:4: job x: step 1: docker/setup-buildx-action input append is not allowed", d3Finding}},
	{"fail-27-4b-ci-buildx-version-endpoint", unchanged, map[string]string{".github/workflows/other.yml": buildxWorkflow("          version: latest\n          endpoint: tcp://192.0.2.1:1234\n")},
		[]string{"other.yml:4: job x: step 1: docker/setup-buildx-action input endpoint is not allowed", "other.yml:4: job x: step 1: docker/setup-buildx-action input version is not allowed", d3Finding}},
	{"fail-27-4b-ci-buildx-floating", unchanged, map[string]string{".github/workflows/other.yml": "permissions:\n  contents: read\njobs:\n  x:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: docker/setup-buildx-action@f87e5991a6d7451dcb8d9637bfbc97413f497069 # v4.4.1\n"},
		[]string{"other.yml:4: job x: step 1: docker/setup-buildx-action starts BuildKit from the floating moby/buildkit:buildx-stable-1", d3Finding}},
	// #75: push by digest under the bare repository, in both push jobs.
	// The old texts of run 43401448419 are refused.
	{"fail-75-rehearsal-old-text", inJob("push-rehearsal", rehearsalTagsLine+"        "+pushOutputTrue, pushOutputFalse), nil, []string{
		"job push-rehearsal: BAKE_SET line \"${{ matrix.image }}.output=type=image,push-by-digest=true,name-canonical=true,push=false\" is not in the release policy",
		"job push-rehearsal: BAKE_SET lacks the line \"" + strings.TrimSuffix(rehearsalTagsLine, "\n") + "\"",
		"job push-rehearsal: BAKE_SET lacks the line \"" + strings.TrimSuffix(pushOutputTrue, "\n") + "\""}},
	{"fail-75-push-old-text", inJob("push", pushTagsLine+"        ", ""), nil, []string{"job push: BAKE_SET lacks the line \"" + strings.TrimSuffix(pushTagsLine, "\n") + "\" (P3)"}},
	{"fail-75-rehearsal-ghcr", inJob("push-rehearsal", "tags=localhost:5000/pklnx/", "tags=ghcr.io/pklnx/"), nil, []string{
		"job push-rehearsal: BAKE_SET line \"" + strings.TrimSuffix(pushTagsLine, "\n") + "\" is not in the release policy",
		"job push-rehearsal: BAKE_SET lacks the line \"" + strings.TrimSuffix(rehearsalTagsLine, "\n") + "\""}},
	{"fail-75-push-localhost", inJob("push", "tags=ghcr.io/pklnx/", "tags=localhost:5000/pklnx/"), nil, []string{
		"job push: BAKE_SET line \"" + strings.TrimSuffix(rehearsalTagsLine, "\n") + "\" is not in the release policy",
		"job push: BAKE_SET lacks the line \"" + strings.TrimSuffix(pushTagsLine, "\n") + "\""}},
	{"fail-75-tags-with-version", inJob("push", bakeRepoExpr+"\n", bakeRepoExpr+":${{ matrix.arch }}\n"), nil, []string{
		"job push: BAKE_SET line \"${{ matrix.image }}.tags=ghcr.io/pklnx/" + bakeRepoExpr + ":${{ matrix.arch }}\" is not in the release policy",
		"job push: BAKE_SET lacks the line \"" + strings.TrimSuffix(pushTagsLine, "\n") + "\""}},
	{"fail-75-tags-in-build", inJob("build", "scope=release-${{ matrix.image }}-${{ matrix.arch }}\n", "scope=release-${{ matrix.image }}-${{ matrix.arch }}\n        "+pushTagsLine), nil, []string{
		"job build: BAKE_SET line \"" + strings.TrimSuffix(pushTagsLine, "\n") + "\" is not in the release policy"}},
	// The registry service: only in push-rehearsal, and exactly.
	{"fail-75-services-in-push", inJob("push", jobEnvStart, registryService+jobEnvStart), nil, []string{"job push: services is not allowed: only push-rehearsal has services: its registry"}},
	{"fail-75-services-in-index", inJob("index", "    outputs:\n", registryService+"    outputs:\n"), nil, []string{"job index: services is not allowed: only push-rehearsal has services: its registry"}},
	{"fail-75-services-missing", inJob("push-rehearsal", registryService, ""), nil, []string{"job push-rehearsal: services must be exactly map[registry:map[image:" + registryImage + " ports:[127.0.0.1:5000:5000]]]: the rehearsal pushes to its own registry"}},
	{"fail-75-service-all-addresses", inJob("push-rehearsal", `"127.0.0.1:5000:5000"`, `"0.0.0.0:5000:5000"`), nil, []string{"job push-rehearsal: services must be exactly map[registry:map[image:" + registryImage + " ports:[127.0.0.1:5000:5000]]] (the pinned registry on loopback only, no env, options, credentials, volumes or other port; #75), got map[registry:map[image:" + registryImage + " ports:[0.0.0.0:5000:5000]]]"}},
	{"fail-75-service-no-address", inJob("push-rehearsal", `"127.0.0.1:5000:5000"`, `"5000:5000"`), nil, []string{"job push-rehearsal: services must be exactly"}},
	{"fail-75-service-second-port", inJob("push-rehearsal", `"127.0.0.1:5000:5000"]`, `"127.0.0.1:5000:5000", "127.0.0.1:5001:5001"]`), nil, []string{"job push-rehearsal: services must be exactly"}},
	{"fail-75-service-env", inJob("push-rehearsal", registryPorts, registryPorts+"        env:\n          REGISTRY_HTTP_ADDR: 0.0.0.0:5000\n"), nil, []string{"job push-rehearsal: services must be exactly"}},
	{"fail-75-service-options", inJob("push-rehearsal", registryPorts, registryPorts+"        options: --network host\n"), nil, []string{"job push-rehearsal: services must be exactly"}},
	{"fail-75-service-credentials", inJob("push-rehearsal", registryPorts, registryPorts+"        credentials:\n          username: x\n          password: ${{ secrets.X }}\n"), nil, []string{"job push-rehearsal: services must be exactly"}},
	{"fail-75-service-volumes", inJob("push-rehearsal", registryPorts, registryPorts+"        volumes:\n          - /var/run/docker.sock:/var/run/docker.sock\n"), nil, []string{"job push-rehearsal: services must be exactly"}},
	{"fail-75-service-unpinned", inJob("push-rehearsal", "image: "+registryImage, "image: registry:3"), nil, []string{"job push-rehearsal: services must be exactly", `job push-rehearsal: service registry image "registry:3" is not pinned`}},
	{"fail-75-service-other-image", inJob("push-rehearsal", "image: "+registryImage, "image: mirror.gcr.io/library/registry:3.1.1@sha256:"+strings.Repeat("a", 64)), nil, []string{"job push-rehearsal: services must be exactly"}},
	{"fail-75-service-second", inJob("push-rehearsal", registryPorts, registryPorts+"      cache:\n        image: "+registryImage+"\n"), nil, []string{"job push-rehearsal: services must be exactly"}},
	// network=host only in push-rehearsal's builder.
	{"fail-75-host-network-push", inJob("push", bridgeDriverOpts, hostDriverOpts), nil, []string{"job push: step 3 must be exactly uses docker/setup-buildx-action@" + actionPins["docker/setup-buildx-action"]}},
	{"fail-75-host-network-index", inJob("index", bridgeDriverOpts, hostDriverOpts), nil, []string{"job index: step 3 must be exactly uses docker/setup-buildx-action@"}},
	{"fail-75-host-network-build", inJob("build", bridgeDriverOpts, hostDriverOpts), nil, []string{"job build: step 4 uses docker/setup-buildx-action with"}},
	{"fail-75-rehearsal-bridge", inJob("push-rehearsal", "            network=host\n", ""), nil, []string{"job push-rehearsal: step 3 must be exactly uses docker/setup-buildx-action@"}},
	// #77, principle A. The regression test: 1f29fb1's four bare
	// conditions, which its P6 accepted and which skipped attest,
	// attest-assets, release and latest in run 43420238830.
	{"fail-77-old-bare-if", all(setIf("attest", releaseRealIf), setIf("attest-assets", releaseRealIf), setIf("release", releaseRealIf), setIf("latest", releaseRealIf)), nil, []string{
		formFinding("attest"), formFinding("attest-assets"), formFinding("release"), formFinding("latest"),
		realRunGives + "missing attest, attest-assets, release, latest (#77)"}},
	{"fail-77-attest-assets-bare", setIf("attest-assets", releaseRealIf), nil, []string{formFinding("attest-assets"), realRunGives + "missing attest-assets, release, latest (#77)"}},
	// All of index's ancestors run in a real run, so the simulation passes:
	// the form rule goes beyond it.
	{"fail-77-index-bare", setIf("index", releaseRealIf), nil, []string{formFinding("index")}},
	{"fail-77-missing-cancelled", setIf("attest-assets", "${{ !inputs.dry_run && needs.bundle.result == 'success' }}"), nil, []string{formFinding("attest-assets"), realRunGives + "missing attest-assets, release, latest (#77)"}},
	{"fail-77-always", setIf("release", strings.Replace(pinnedReleaseConds["release"], "!cancelled()", "always()", 1)), nil, []string{formFinding("release")}},
	{"fail-77-missing-need-result", setIf("release", strings.Replace(pinnedReleaseConds["release"], " && needs.attest.result == 'success'", "", 1)), nil, []string{formFinding("release"),
		"release.yml: in a real run where attest fails, the conditions give extra release, latest: a job after a failed need must be skipped"}},
	{"fail-77-mode-mismatch", setIf("attest-assets", "${{ !cancelled() && inputs.dry_run && needs.bundle.result == 'success' }}"), nil, []string{formFinding("attest-assets"),
		dryRunGives + "extra attest-assets (#77)", realRunGives + "missing attest-assets, release, latest (#77)"}},
	{"fail-77-non-direct-need", setIf("attest-assets", "${{ !cancelled() && !inputs.dry_run && needs.index.result == 'success' }}"), nil, []string{formFinding("attest-assets"),
		"job attest-assets: rule 7 cannot evaluate its if (index is not a direct need"}},
	{"fail-77-unknown-term", setIf("latest", strings.TrimSuffix(pinnedReleaseConds["latest"], " }}")+" && github.ref == 'refs/heads/main' }}"), nil, []string{formFinding("latest"),
		`job latest: rule 7 cannot evaluate its if (the term "github.ref")`}},
	// A value GitHub reads as a string is simulated as always true (with
	// the implicit success()), so its effect on the job sets shows too.
	{"fail-77-two-wrappers", setIf("attest-assets", "${{ !cancelled() && !inputs.dry_run }} && ${{ needs.bundle.result == 'success' }}"), nil, []string{formFinding("attest-assets"),
		"job attest-assets: rule 7 cannot evaluate its if (more than one ${{ }}", realRunGives + "missing attest-assets, release, latest (#77)"}},
	// Review A, B1: whitespace around the wrapper is refused, never
	// trimmed. A block scalar keeps its trailing newline, and GitHub reads
	// the value as a string, which is true: push would run in a dry run.
	{"fail-77-if-block-scalar", inJob("push", "    if: ${{ !inputs.dry_run }}\n", "    if: |\n      ${{ !inputs.dry_run }}\n"), nil, []string{
		`job push: rule 7 cannot evaluate its if (whitespace around the ${{ }} ("${{ !inputs.dry_run }}\n")`,
		"job push: if must be exactly ${{ !inputs.dry_run }} (P6", dryRunGives + "extra push (#77)"}},
	{"fail-77-if-quoted-space", setIf("latest", `"`+pinnedReleaseConds["latest"]+` "`), nil, []string{formFinding("latest"),
		"job latest: rule 7 cannot evaluate its if (whitespace around the ${{ }}", realRunGives + "missing latest (#77)"}},
	{"fail-77-if-unicode-space", setIf("attest-assets", pinnedReleaseConds["attest-assets"]+" "), nil, []string{formFinding("attest-assets"),
		"job attest-assets: rule 7 cannot evaluate its if (whitespace around the ${{ }}", realRunGives + "missing attest-assets, release, latest (#77)"}},
	// E-3: the policy's needs order is canonical, so a reordered needs with
	// the terms in that order gives exactly one finding, the form's.
	{"fail-77-reordered-needs", all(inJob("release", "    needs: [version, bundle, attest, attest-assets]\n", "    needs: [attest-assets, attest, bundle, version]\n"),
		setIf("release", "${{ !cancelled() && !inputs.dry_run && needs.attest-assets.result == 'success' && needs.attest.result == 'success' && needs.bundle.result == 'success' && needs.version.result == 'success' }}")),
		nil, []string{formFinding("release")}},
	// Principle B: the two architectures of a package never push at once.
	{"fail-77-arm64-parallel", inJob("push-arm64", "    needs: [version, build, push]\n", "    needs: [version, build]\n"), nil, []string{
		"job push-arm64: needs must be exactly [version build push]", "job push-arm64: rule 7 cannot evaluate its if (push is not a direct need",
		"job push-arm64: needs must include push, so every arm64 row starts after every amd64 row has created its package (P9, #77)"}},
	{"fail-77-push-both-arches", inJob("push", "        arch: [amd64]\n", "        arch: [amd64, arm64]\n"), nil, []string{"job push: strategy must be map[fail-fast:false matrix:map[arch:[amd64] image:[nuntius postfix unbound olefy sogo dovecot]]], so every tested amd64 row is pushed"}},
	{"fail-77-arm64-other-images", inJob("push-arm64", "image: [nuntius, postfix, unbound, olefy, sogo, dovecot]", "image: [nuntius, postfix, unbound, olefy]"), nil, []string{"job push-arm64: strategy must be map[fail-fast:false matrix:map[arch:[arm64] image:[nuntius postfix unbound olefy sogo dovecot]]], so every tested arm64 row is pushed, after push (#77)"}},
	{"fail-77-arm64-extra-step", runStepBefore("push-arm64", "echo arm64 only"), nil, []string{"job push-arm64 has 11 steps; the release policy has exactly 10", "(P4): \"echo arm64 only\""}},
}

// The findings of principle A's job sets (#77).
const (
	dryRunGives  = "release.yml: in a dry run the jobs that run must be exactly version, build, push-rehearsal, bundle, but the conditions give "
	realRunGives = "release.yml: in a real run the jobs that run must be exactly version, build, push, push-arm64, index, bundle, attest, attest-assets, release, latest, but the conditions give "
)

// all applies the mutations in order.
func all(ms ...mutation) mutation {
	return func(t *testing.T, wf string) string {
		for _, m := range ms {
			wf = m(t, wf)
		}
		return wf
	}
}

// setIf replaces a job's pinned condition with cond.
func setIf(job, cond string) mutation {
	return inJob(job, "    if: "+pinnedReleaseConds[job]+"\n", "    if: "+cond+"\n")
}

// formFinding is the start of the form rule's finding for a job: the
// exact condition and its first mode-exclusive ancestor.
func formFinding(job string) string {
	anc := map[string]string{"index": "push is skipped in a dry run", "push-arm64": "push is skipped in a dry run"}[job]
	if anc == "" {
		anc = "push-rehearsal is skipped in a real run"
	}
	return "job " + job + ": if must be exactly " + pinnedReleaseConds[job] + " (P6, #77): its ancestor " + anc
}

// builderCases are the red fixtures of #66 D2 and D3, in the tree of
// pass-27-release: a change to its release.yml (the jobs build and bundle,
// which rule 7 does not hold to exact steps) or another workflow,
// other.yml.
func builderCases() []releaseCase {
	other := func(wf string) map[string]string { return map[string]string{".github/workflows/other.yml": wf} }
	run := func(text string) map[string]string { return other(otherWorkflow("", "", "      - run: "+text+"\n")) }
	cases := []releaseCase{
		// D2: a step creates or selects another builder or context, in any
		// workflow.
		{"fail-66-d2-other-buildx-create", unchanged, run("docker buildx create --use --name other"), []string{"other.yml:4: job x: step 1 runs buildx create" + d2Runs}},
		{"fail-66-d2-other-buildx-use", unchanged, run("docker buildx use other"), []string{"other.yml:4: job x: step 1 runs buildx use" + d2Runs}},
		{"fail-66-d2-other-buildx-plugin", unchanged, run("/usr/libexec/docker/cli-plugins/docker-buildx --builder default use other"), []string{"other.yml:4: job x: step 1 runs buildx use" + d2Runs}},
		{"fail-66-d2-other-builder-alias", unchanged, run("docker builder create --use"), []string{"other.yml:4: job x: step 1 runs docker builder create" + d2Runs}},
		{"fail-66-d2-other-context-use", unchanged, run("docker context use other"), []string{"other.yml:4: job x: step 1 runs docker context use" + d2Runs}},
		{"fail-66-d2-other-context-create", unchanged, run("docker context create remote --docker host=tcp://192.0.2.1:2376"), []string{"other.yml:4: job x: step 1 runs docker context create" + d2Runs}},
		{"fail-66-d2-other-context-import", unchanged, run("docker --log-level warn context import remote remote.tar"), []string{"other.yml:4: job x: step 1 runs docker context import" + d2Runs}},
		{"fail-66-d2-other-bash-c", unchanged, run(`bash -c "docker buildx use other"`), []string{"other.yml:4: job x: step 1 runs buildx use" + d2Runs}},
		{"fail-66-d2-other-github-script", unchanged, other(otherWorkflow("", "", "      - uses: actions/github-script@"+sha40+"\n        with:\n          script: await exec.exec('docker', ['context', 'use', 'other'])\n")),
			[]string{"other.yml:4: job x: step 1 runs docker context use" + d2Runs}},
		// In release.yml's jobs without exact steps, and in a script the
		// build job runs.
		{"fail-66-d2-release-build-buildx-create", inJob("build", "      - name: SBOM\n", "      - run: docker buildx create --use --name other\n      - name: SBOM\n"),
			nil, []string{"job build: step 14 runs buildx create" + d2Runs}},
		{"fail-66-d2-release-bundle-context-use", inJob("bundle", "      - uses: actions/upload-artifact", "      - run: docker context use other\n      - uses: actions/upload-artifact"),
			nil, []string{"job bundle: step 10 runs docker context use" + d2Runs}},
		{"fail-66-d2-release-build-script", inJob("build", "      - name: SBOM\n", "      - run: sh scripts/builder.sh\n      - name: SBOM\n"),
			map[string]string{"scripts/builder.sh": "#!/bin/sh\nset -eu\ndocker buildx use other\n"}, []string{"job build: step 14 runs buildx use in scripts/builder.sh" + d2Runs}},
		{"fail-66-d2-release-bundle-step-env", inJob("bundle", "      - uses: actions/upload-artifact", "      - env:\n          DOCKER_HOST: tcp://192.0.2.1:2375\n        run: echo\n      - uses: actions/upload-artifact"),
			nil, []string{"job bundle: step 10: env sets DOCKER_HOST"}},
		// An env the check cannot read, outside release.yml (rule 7 reports
		// it in release.yml).
		{"fail-66-d2-other-step-env-expression", unchanged, other(otherWorkflow("", "", "      - env: ${{ fromJSON('{\"DOCKER_HOST\":\"tcp://192.0.2.1:2375\"}') }}\n        run: echo\n")),
			[]string{"other.yml:4: job x: step 1: env is not a mapping"}},
		{"fail-66-d2-other-job-env-expression", unchanged, other(otherWorkflow("", "    env: ${{ fromJSON('{}') }}\n", "      - run: echo\n")),
			[]string{"other.yml:4: job x: job env is not a mapping"}},
		// D3: outside release.yml, exactly CI's setup-buildx inputs.
		{"fail-66-d3-network-host", unchanged, other(buildxWorkflowWith("          driver-opts: |\n            image=" + buildkitImage + "\n            network=host\n" + buildxConfig)), []string{d3Finding}},
		{"fail-66-d3-config-changed", unchanged, other(buildxWorkflowWith("          driver-opts: image=" + buildkitImage + "\n          buildkitd-config-inline: |\n            [registry.\"docker.io\"]\n              mirrors = [\"mirror.example.org\"]\n")), []string{d3Finding}},
		{"fail-66-d3-config-extra", unchanged, other(buildxWorkflow("            [worker.oci]\n              gc = false\n")), []string{d3Finding}},
		{"fail-66-d3-config-missing", unchanged, other(buildxWorkflowWith("          driver-opts: image=" + buildkitImage + "\n")), []string{d3Finding}},
		{"fail-66-d3-driver-explicit", unchanged, other(buildxWorkflow("          driver: docker-container\n")), []string{d3Finding}},
	}
	// D2: each of the three keys at each env level is one finding.
	for _, k := range []string{"BUILDX_BUILDER", "DOCKER_CONTEXT", "DOCKER_HOST"} {
		cases = append(cases,
			releaseCase{"fail-66-d2-workflow-env-" + k, unchanged, other(otherWorkflow("env:\n  "+k+": x\n", "", "      - run: echo\n")), []string{"other.yml:1: workflow env sets " + k}},
			releaseCase{"fail-66-d2-job-env-" + k, unchanged, other(otherWorkflow("", "    env:\n      "+k+": x\n", "      - run: echo\n")), []string{"other.yml:4: job x: job env sets " + k}},
			releaseCase{"fail-66-d2-step-env-" + k, unchanged, other(otherWorkflow("", "", "      - env:\n          "+k+": x\n        run: echo\n")), []string{"other.yml:4: job x: step 1: env sets " + k}},
		)
	}
	return cases
}

// TestBuilderRules: #66 D2 and D3, each case one change with exactly its
// findings; and the repository's own workflows give none of them.
func TestBuilderRules(t *testing.T) {
	runReleaseCases(t, builderCases())
	for _, p := range []string{"../../.github/workflows/ci.yml", releaseWorkflow} {
		src, err := os.ReadFile(p) //nolint:gosec // the repository's own workflow
		if err != nil {
			t.Fatal(err)
		}
		findings, _, err := CheckWorkflow(src, p == releaseWorkflow, func(text, workdir string, shell bool) ([]refText, []string) {
			return referencedTexts("../..", text, workdir, shell)
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range findings {
			if strings.Contains(f.Msg, "#66 D") {
				t.Errorf("%s: %v", p, f)
			}
		}
	}
}

// copyTree copies the fixture tree to dir.
func copyTree(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.WalkDir(from, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(to, rel), 0o750)
		}
		b, err := os.ReadFile(p) //nolint:gosec // the test's own fixture
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(to, rel), b, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestReleaseSurface is test 18: each fail-27-* case is red for its
// stated findings, and only those. CHECK_IMAGE_PINS_DUMP=<dir> writes each
// case's tree there, for the counter-proof against the base commit.
func TestReleaseSurface(t *testing.T) {
	runReleaseCases(t, releaseCases)
}

// runReleaseCases runs each case on its own copy of pass-27-release.
func runReleaseCases(t *testing.T, cases []releaseCase) {
	t.Helper()
	base := releaseFixture(t)
	dump := os.Getenv("CHECK_IMAGE_PINS_DUMP")
	seen := map[string]bool{}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if seen[c.name] {
				t.Fatalf("duplicate case name")
			}
			seen[c.name] = true
			root := t.TempDir()
			if dump != "" {
				root = filepath.Join(dump, c.name)
			}
			copyTree(t, releaseFixtureDir, root)
			wf := c.mutate(t, base)
			if wf == base && len(c.extra) == 0 {
				t.Fatal("the case changes nothing")
			}
			write(t, root, ".github/workflows/release.yml", wf)
			for p, s := range c.extra {
				write(t, root, p, s)
			}
			var out, errOut bytes.Buffer
			code := run([]string{root}, &out, &errOut)
			if code != 1 {
				t.Fatalf("exit %d, want 1:\n%s%s", code, out.String(), errOut.String())
			}
			for _, w := range c.want {
				if !strings.Contains(out.String(), w) {
					t.Errorf("output lacks %q", w)
				}
			}
			if n := strings.Count(out.String(), "\n") - 1; n != len(c.want) {
				t.Errorf("%d findings, want %d", n, len(c.want))
			}
			if t.Failed() {
				t.Logf("output:\n%s%s", out.String(), errOut.String())
			}
		})
	}
}

// TestPushJobScript: a script on the push jobs' allowlist (empty in the
// repository; the test brings its own) may hold no forwarding function,
// eval, sh -c, source or xargs (P5).
func TestPushJobScript(t *testing.T) {
	cases := []struct {
		src  string
		want []string
	}{
		{"#!/bin/sh\nf() { \"$1\"; }\nf make publish\n", []string{"function f runs its arguments as a command"}},
		{"#!/bin/sh\nretry() { for i in 1 2; do \"$@\" && return; done; }\nretry docker push x\n", []string{"function retry runs its arguments as a command"}},
		{"#!/bin/sh\neval \"$X\"\n", []string{"runs eval:"}},
		{"#!/bin/sh\n. ./lib.sh\n", []string{"runs .:"}},
		{"#!/bin/sh\nxargs make < list\n", []string{"runs xargs:"}},
		{"#!/bin/sh\nbash -c \"$CMD\"\n", []string{"runs bash -c:"}},
		{"#!/bin/sh\nlog() { echo \"$1\"; }\nlog hello\n", nil},
	}
	for _, c := range cases {
		got := checkPushJobScript([]byte(c.src))
		if len(got) != len(c.want) {
			t.Errorf("%q: findings %q, want %d", c.src, got, len(c.want))
			continue
		}
		for i, w := range c.want {
			if !strings.Contains(got[i], w) {
				t.Errorf("%q: finding %q lacks %q", c.src, got[i], w)
			}
		}
	}
	// In repository mode, an allowlisted script is read and checked.
	root := t.TempDir()
	copyTree(t, releaseFixtureDir, root)
	write(t, root, "scripts/push.sh", "#!/bin/sh\nf() { \"$1\"; }\nf make publish\n")
	pushJobScripts["scripts/push.sh"] = true
	defer delete(pushJobScripts, "scripts/push.sh")
	var out, errOut bytes.Buffer
	if code := run([]string{root}, &out, &errOut); code != 1 || !strings.Contains(out.String(), "push.sh:0: function f runs its arguments") {
		t.Fatalf("exit %d, want 1 with the function named:\n%s%s", code, out.String(), errOut.String())
	}
}

// TestReleaseBuildMode is test 19: build mode in release.yml resolves the
// exact output, attest and cache lines, the tags and VERSION.
func TestReleaseBuildMode(t *testing.T) {
	if !haveBuildx(t) {
		t.Skip("docker buildx is not available")
	}
	repo := filepath.Join("testdata", "repos", "pass-27-bake")
	t.Setenv("PLATFORM", "linux/amd64")
	const (
		from      = "postfix.cache-from=type=gha,scope=release-postfix-amd64"
		tags      = "postfix.tags=ghcr.io/pklnx/nuntius-postfix"
		localTags = "postfix.tags=localhost:5000/pklnx/nuntius-postfix"
		img       = "postfix.output=type=image,push-by-digest=true,name-canonical=true,push=true"
		oci       = "postfix.output=type=oci,dest=pushed.tar"
		attest    = "postfix.attest=type=provenance,mode=max"
		to        = "postfix.cache-to=type=gha,mode=max,scope=release-postfix-amd64"
	)
	push := strings.Join([]string{from, tags, img, oci, attest}, "\n")
	rehearsal := strings.Replace(push, tags, localTags, 1)
	// The texts of run 43401448419 (#75): no tags line; the rehearsal
	// with push=false.
	oldPush := strings.Join([]string{from, img, oci, attest}, "\n")
	oldRehearsal := strings.Replace(oldPush, "push=true", "push=false", 1)
	cases := []struct {
		name, target, sets, version string
		registry                    *string
		code                        int
		want                        string
	}{
		{"build row", "postfix", to, "0.1.0", nil, 0, "build postfix resolves to pinned images"},
		{"push row", "postfix", push, "0.1.0", nil, 0, "build postfix resolves to pinned images"},
		{"rehearsal row", "postfix", rehearsal, "0.1.0", nil, 0, "build postfix resolves to pinned images"},
		// #75: the bare repository, push=true, push-by-digest=true.
		{"old push text", "postfix", oldPush, "0.1.0", nil, 1, "a release push's tags must be exactly [ghcr.io/pklnx/nuntius-postfix] or [localhost:5000/pklnx/nuntius-postfix], the bare repository: BuildKit refuses push-by-digest of a tagged name (#75), got [ghcr.io/pklnx/nuntius-postfix:0.1.0]"},
		{"old rehearsal text", "postfix", oldRehearsal, "0.1.0", nil, 1, "(push=false never enters BuildKit's push path, #75)"},
		{"rehearsal push=false", "postfix", strings.Replace(rehearsal, "push=true", "push=false", 1), "0.1.0", nil, 1, "a release build's output must be exactly [type=image,push-by-digest=true,name-canonical=true,push=true type=oci,dest=pushed.tar]"},
		{"push-by-digest missing", "postfix", strings.Replace(push, "push-by-digest=true,", "", 1), "0.1.0", nil, 1, "needs push-by-digest=true: without it BuildKit pushes the bare repository as :latest"},
		{"push-by-digest false", "postfix", strings.Replace(push, "push-by-digest=true", "push-by-digest=false", 1), "0.1.0", nil, 1, "needs push-by-digest=true: without it BuildKit pushes the bare repository as :latest"},
		{"tags with the version", "postfix", strings.Replace(push, tags, tags+":0.1.0", 1), "0.1.0", nil, 1, "got [ghcr.io/pklnx/nuntius-postfix:0.1.0]"},
		{"tags of another registry", "postfix", strings.Replace(push, tags, "postfix.tags=ghcr.io/other/nuntius-postfix", 1), "0.1.0", nil, 1, "got [ghcr.io/other/nuntius-postfix]"},
		{"tags of another image", "postfix", strings.Replace(push, tags, "postfix.tags=localhost:5000/pklnx/nuntius-olefy", 1), "0.1.0", nil, 1, "got [localhost:5000/pklnx/nuntius-olefy]"},
		{"two names", "postfix", strings.Replace(push, tags, tags+","+strings.TrimPrefix(localTags, "postfix.tags="), 1), "0.1.0", nil, 1, "got [ghcr.io/pklnx/nuntius-postfix,localhost:5000/pklnx/nuntius-postfix]"},
		{"build row with bare tags", "postfix", to + "\n" + tags, "0.1.0", nil, 1, "a release build's tags must be exactly [ghcr.io/pklnx/nuntius-postfix:0.1.0] (the build job's tested image)"},
		{"attest sbom", "postfix", strings.Replace(push, attest, "postfix.attest=type=sbom", 1), "0.1.0", nil, 1, "a release build's attest must be exactly"},
		{"attest generator", "postfix", strings.Replace(push, attest, attest+",generator=docker.io/attacker/gen:latest", 1), "0.1.0", nil, 1, "a release build's attest must be exactly"},
		{"foreign scope", "postfix", strings.Replace(push, "release-postfix-amd64", "release-olefy-amd64", 1), "0.1.0", nil, 1, "a release build's cache-from must be exactly"},
		{"CI scope in a release build", "postfix", strings.Replace(push, from, "postfix.cache-from=type=gha,scope=postfix-amd64", 1), "0.1.0", nil, 1, `target "postfix": output is not allowed`},
		{"VERSION=dev", "postfix", push, "dev", nil, 1, `a release build needs VERSION as X.Y.Z`},
		{"REGISTRY set", "postfix", push, "0.1.0", ptr("ghcr.io/other"), 1, "a release build takes the default REGISTRY"},
		{"output to a registry", "postfix", push + "\npostfix.output=type=registry", "0.1.0", nil, 1, "a release build's output must be exactly"},
		{"OCI dest elsewhere", "postfix", strings.Replace(push, "dest=pushed.tar", "dest=out/pushed.tar", 1), "0.1.0", nil, 1, "a release build's output must be exactly"},
		{"push and cache-to", "postfix", push + "\n" + to, "0.1.0", nil, 1, "a release build's cache-to must be exactly"},
		{"build with cache-from", "postfix", to + "\n" + strings.Replace(from, "cache-from", "cache-from", 1), "0.1.0", nil, 1, "a release build's cache-from must be exactly"},
		// A target tag of another repository (the tags replace the
		// output's name with push-by-digest; buildx build/opt.go).
		{"foreign tag", "other", strings.ReplaceAll(oldPush, "postfix", "other"), "0.1.0", nil, 1, "a release push's tags must be exactly [ghcr.io/pklnx/nuntius-other] or [localhost:5000/pklnx/nuntius-other]"},
		{"foreign tag, build row", "other", strings.ReplaceAll(to, "postfix", "other"), "0.1.0", nil, 1, "a release build's tags must be exactly [ghcr.io/pklnx/nuntius-other:0.1.0]"},
		// Outside a release build, output and attest stay forbidden.
		{"output in CI", "postfix", "postfix.cache-from=type=gha,scope=postfix-amd64\n" + oci, "", nil, 1, `target "postfix": output is not allowed`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("VERSION", c.version)
			if c.version == "" {
				os.Unsetenv("VERSION") //nolint:errcheck // t.Setenv restores it
			}
			if c.registry != nil {
				t.Setenv("REGISTRY", *c.registry)
			} else {
				t.Setenv("REGISTRY", "")
				os.Unsetenv("REGISTRY") //nolint:errcheck // t.Setenv restores it
			}
			var out, errOut bytes.Buffer
			code := run([]string{"-build", c.target, "-build-set", c.sets, repo}, &out, &errOut)
			if code != c.code || !strings.Contains(out.String(), c.want) {
				t.Fatalf("exit %d, want %d with %q:\n%s%s", code, c.code, c.want, out.String(), errOut.String())
			}
		})
	}
}

func ptr(s string) *string { return &s }

// TestBuildRefusesPushedTar: -build fails if pushed.tar exists in any form
// before the bake step (revision 3, B5): a file, a directory, or a
// symlink, also a committed one that would redirect the OCI output.
func TestBuildRefusesPushedTar(t *testing.T) {
	for _, kind := range []string{"file", "dir", "symlink", "dangling symlink"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			p := filepath.Join(root, pushedTar)
			var err error
			switch kind {
			case "file":
				err = os.WriteFile(p, nil, 0o600)
			case "dir":
				err = os.Mkdir(p, 0o750)
			case "symlink":
				err = os.Symlink(filepath.Join(root, "elsewhere"), p)
				if err == nil {
					err = os.WriteFile(filepath.Join(root, "elsewhere"), nil, 0o600)
				}
			case "dangling symlink":
				err = os.Symlink("/nonexistent/nuntius", p)
			}
			if err != nil {
				t.Fatal(err)
			}
			if msg := pushedTarProblem(root); !strings.Contains(msg, "exists before the build") {
				t.Fatalf("got %q, want a refusal", msg)
			}
		})
	}
	if msg := pushedTarProblem(t.TempDir()); msg != "" {
		t.Fatalf("an empty tree: %q", msg)
	}
}

// ghStub stands in for gh on PATH in TestReleaseTagLines (#66 D1). It
// logs every call to $STUB_LOG and answers:
//   - `api [--paginate] repos/example/repo/releases?per_page=100 --jq F`
//     from the page $STUB_PAGE through the call's own filter F (the
//     system jq; gh prints strings raw), or fails like a server error
//     when $STUB_FAIL_LIST is set;
//   - `release view` with gh's "release not found", the answer cli/cli's
//     FetchRelease gives when the GraphQL draft lookup fails (the
//     fail-open D1 describes);
//   - the POST of a ref and the DELETE of a release or a tag, and `release
//     delete`, with success.
//
// Anything else exits 2 with "stub gh:", which the test refuses.
const ghStub = `#!/bin/sh
printf '%s\n' "$*" >>"$STUB_LOG"
if [ "$1" = release ]; then
  case "$2" in
  view) echo "release not found" >&2; exit 1 ;;
  delete) exit 0 ;;
  esac
  echo "stub gh: unexpected call: $*" >&2
  exit 2
fi
if [ "$1" != api ]; then
  echo "stub gh: unexpected call: $*" >&2
  exit 2
fi
shift
method=GET
filter=
path=
while [ $# -gt 0 ]; do
  case "$1" in
  --method|-X) method=$2; shift 2 ;;
  --jq|-q) filter=$2; shift 2 ;;
  -f|-F) shift 2 ;;
  --paginate|--silent) shift ;;
  -*) echo "stub gh: unknown option $1" >&2; exit 2 ;;
  *) path=$1; shift ;;
  esac
done
case "$method $path" in
"GET repos/example/repo/releases?per_page=100")
  if [ -n "${STUB_FAIL_LIST:-}" ]; then
    echo "HTTP 502: Bad Gateway" >&2
    exit 1
  fi
  exec jq -r "$filter" "$STUB_PAGE" ;;
"POST repos/example/repo/git/refs" | "DELETE repos/example/repo/releases/"* | "DELETE repos/example/repo/git/refs/tags/"*)
  exit 0 ;;
esac
echo "stub gh: unexpected call: $method $path" >&2
exit 2
`

// lineCreateTag5bce151 is lineCreateTag before #66 D1 (5bce151): it asks
// gh release view, which answers "release not found" when its GraphQL
// draft lookup fails, so it creates the tag although a draft exists.
const lineCreateTag5bce151 = `if [[ ! "$VERSION" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
  echo "::error::not a release version: '$VERSION'"
  exit 1
fi
if out=$(gh release view "v$VERSION" --repo "$GITHUB_REPOSITORY" --json isDraft --jq .isDraft 2>&1); then
  echo "::error::a release v$VERSION exists (draft: $out); delete it if it is a leftover, then run again"
  exit 1
elif [ "$out" != "release not found" ]; then
  echo "::error::could not check for the release v$VERSION: $out"
  exit 1
fi
if ! gh api --method POST "repos/$GITHUB_REPOSITORY/git/refs" -f "ref=refs/tags/v$VERSION" -f "sha=$GITHUB_SHA" --silent; then
  echo "::error::could not create the tag v$VERSION on $GITHUB_SHA; does it exist?"
  exit 1
fi`

// TestReleaseTagLines runs the release job's tag and cleanup lines (rule
// 7 holds release.yml to exactly these constants) as GitHub runs a bash
// step, `bash --noprofile --norc -eo pipefail`, with ghStub first on PATH
// and no network: on a listed release of the tag, a draft included, and
// on a failed list call, the tag step refuses before it creates the tag,
// and the cleanup deletes only drafts, never past a published release
// (#66 D1). The last case is the regression proof: under the stub, the
// line of 5bce151 creates the tag although a draft is listed.
func TestReleaseTagLines(t *testing.T) {
	for _, tool := range []string{"bash", "sh", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("the test runs the step with %s: %v", tool, err)
		}
	}
	const (
		sha    = "0123456789abcdef0123456789abcdef01234567"
		post   = "api --method POST repos/example/repo/git/refs -f ref=refs/tags/v0.2.0 -f sha=" + sha + " --silent"
		delTag = "api --method DELETE repos/example/repo/git/refs/tags/v0.2.0 --silent"
		// The page: releases of other tags (near misses of v0.2.0
		// included), a draft and a published release of v0.2.0.
		others    = `{"id":101,"tag_name":"v0.1.0","draft":false},{"id":102,"tag_name":"v0.2.0-rc.1","draft":true},{"id":103,"tag_name":"v0.12.0","draft":false},{"id":104,"tag_name":"0.2.0","draft":true}`
		draft     = `{"id":202,"tag_name":"v0.2.0","draft":true}`
		draft2    = `{"id":204,"tag_name":"v0.2.0","draft":true}`
		published = `{"id":303,"tag_name":"v0.2.0","draft":false}`
	)
	delRelease := func(id string) string { return "api --method DELETE repos/example/repo/releases/" + id + " --silent" }
	page := func(rs ...string) string { return "[" + strings.Join(rs, ",") + "]" }
	cases := []struct {
		name, line, page string
		failList         bool
		code             int
		calls            []string // the calls that change something, in order
	}{
		{"create: a draft of the tag", lineCreateTag, page(others, draft), false, 1, nil},
		{"create: a published release of the tag", lineCreateTag, page(others, published), false, 1, nil},
		{"create: the list call fails", lineCreateTag, page(), true, 1, nil},
		{"create: only other tags", lineCreateTag, page(others), false, 0, []string{post}},
		{"create: no release", lineCreateTag, page(), false, 0, []string{post}},
		{"remove: a draft", lineRemoveTag, page(others, draft), false, 0, []string{delRelease("202"), delTag}},
		{"remove: two drafts", lineRemoveTag, page(draft, others, draft2), false, 0, []string{delRelease("202"), delRelease("204"), delTag}},
		{"remove: a published release", lineRemoveTag, page(others, published), false, 1, nil},
		{"remove: a draft and a published release", lineRemoveTag, page(draft, published), false, 1, nil},
		{"remove: the list call fails", lineRemoveTag, page(), true, 1, nil},
		{"remove: none", lineRemoveTag, page(others), false, 0, []string{delTag}},
		{"regression: 5bce151's create line, a draft of the tag", lineCreateTag5bce151, page(others, draft), false, 0, []string{post}},
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "gh"), []byte(ghStub), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			step, pageFile, log := filepath.Join(dir, "step.sh"), filepath.Join(dir, "page.json"), filepath.Join(dir, "calls")
			for p, s := range map[string]string{step: c.line + "\n", pageFile: c.page, log: ""} {
				if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
			defer cancel()
			cmd := exec.CommandContext(ctx, "bash", "--noprofile", "--norc", "-eo", "pipefail", step)
			cmd.Env = []string{
				"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
				"VERSION=0.2.0", "GITHUB_REPOSITORY=example/repo", "GITHUB_SHA=" + sha,
				"STUB_LOG=" + log, "STUB_PAGE=" + pageFile,
			}
			if c.failList {
				cmd.Env = append(cmd.Env, "STUB_FAIL_LIST=1")
			}
			out, err := cmd.CombinedOutput()
			code := 0
			if err != nil {
				var exit *exec.ExitError
				if !errors.As(err, &exit) {
					t.Fatal(err)
				}
				code = exit.ExitCode()
			}
			b, err := os.ReadFile(log) //nolint:gosec // the test's own file
			if err != nil {
				t.Fatal(err)
			}
			var calls []string
			for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
				if strings.Contains(l, "--method ") || strings.HasPrefix(l, "release delete") {
					calls = append(calls, l)
				}
			}
			switch {
			case code != c.code || !slices.Equal(calls, c.calls):
				t.Errorf("exit %d with the calls %q, want %d with %q", code, calls, c.code, c.calls)
			case strings.Contains(string(out), "stub gh:"):
				t.Errorf("a call the stub does not know")
			case code != 0 && !strings.Contains(string(out), "::error::"):
				t.Errorf("exit %d without an ::error:: line", code)
			}
			if t.Failed() {
				t.Logf("output:\n%s\ncalls:\n%s", out, b)
			}
		})
	}
}

func TestBuildKitModuleLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Limit(t))
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "list", "-m", "-json", "github.com/moby/buildkit")
	cmd.Env = append(os.Environ(), "GOPROXY=off", "GOSUMDB=off", "GOWORK=off", "GOENV=off", "GOTOOLCHAIN=local", "GOFLAGS=-mod=readonly")
	data, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var module buildkitModule
	if err := json.Unmarshal(data, &module); err != nil {
		t.Fatal(err)
	}
	if err := checkBuildkitModule(module, buildkitImage); err != nil {
		t.Fatal(err)
	}
}

func TestBuildKitModuleComparison(t *testing.T) {
	for _, tc := range []struct {
		name   string
		module buildkitModule
		image  string
		want   bool
	}{
		{"match", buildkitModule{Path: "github.com/moby/buildkit", Version: "v0.35.1"}, buildkitImage, true},
		{"module path", buildkitModule{Path: "example.org/buildkit", Version: "v0.35.1"}, buildkitImage, false},
		{"module version", buildkitModule{Path: "github.com/moby/buildkit", Version: "v0.36.0"}, buildkitImage, false},
		{"missing version", buildkitModule{Path: "github.com/moby/buildkit"}, buildkitImage, false},
		{"replacement", buildkitModule{Path: "github.com/moby/buildkit", Version: "v0.35.1", Replace: &buildkitModule{Path: "../local"}}, buildkitImage, false},
		{"image version", buildkitModule{Path: "github.com/moby/buildkit", Version: "v0.35.1"}, strings.Replace(buildkitImage, "v0.35.1", "v0.36.0", 1), false},
		{"image name", buildkitModule{Path: "github.com/moby/buildkit", Version: "v0.35.1"}, strings.Replace(buildkitImage, "moby/", "example/", 1), false},
		{"image missing digest", buildkitModule{Path: "github.com/moby/buildkit", Version: "v0.35.1"}, "moby/buildkit:v0.35.1", false},
		{"image nonrelease", buildkitModule{Path: "github.com/moby/buildkit", Version: "latest"}, strings.Replace(buildkitImage, "v0.35.1", "latest", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkBuildkitModule(tc.module, tc.image)
			if (err == nil) != tc.want {
				t.Fatalf("got %v want match=%v", err, tc.want)
			}
		})
	}
}
