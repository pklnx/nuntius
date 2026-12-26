package password

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/pklnx/nuntius/internal/testwait"
)

// verifiedImageID is an image ID as tools/check-image-pins -verify-built puts
// it out: never a tag that could name another image.
var verifiedImageID = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// TestDovecotInterop runs only in the explicit image harness: the source-built
// nuntius-dovecot that Compose runs, by its verified image ID. Ordinary unit tests
// have no Docker dependency; CI calls scripts/edge-password-test.sh. Every
// invocation is network-none with synthetic inputs and bounded memory.
func TestDovecotInterop(t *testing.T) {
	image := os.Getenv("NUNTIUS_DOVECOT_TEST_IMAGE")
	if image == "" {
		t.Skip("run scripts/edge-password-test.sh for nuntius-dovecot interoperability")
	}
	if !verifiedImageID.MatchString(image) {
		t.Fatal("the verified nuntius-dovecot image ID (sha256:<64 hex>) is required")
	}
	// nuntius-dovecot ships no dovecot.conf (the roles mount theirs): -O runs
	// doveadm on the built-in defaults instead of a configuration file.
	run := func(t *testing.T, args ...string) (string, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
		defer cancel()
		cmdArgs := []string{"run", "--rm", "--pull", "never", "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "128m", "--pids-limit", "32", "--tmpfs", "/tmp:rw,noexec,nosuid,size=8m,mode=1777", "--user", "61143:61143", "--entrypoint", "doveadm", image, "-O", "pw"}
		out, err := exec.CommandContext(ctx, "docker", append(cmdArgs, args...)...).CombinedOutput()
		if ctx.Err() != nil {
			t.Fatal("bounded Dovecot invocation timed out")
		}
		return strings.TrimSpace(string(out)), err
	}
	for _, scheme := range verifySchemes {
		for _, pw := range []string{"x", "päss🔐"} {
			t.Run(scheme+fmt.Sprintf("/bytes%d", len(pw)), func(t *testing.T) {
				args := []string{"-s", scheme, "-p", pw}
				if scheme == SchemeBlfCrypt {
					args = append(args, "-r", "4")
				}
				stored, err := run(t, args...)
				if err != nil {
					t.Fatalf("Dovecot fixture generation failed: %v", err)
				}
				if good, err := Verify(stored, []byte(pw)); err != nil || !good {
					t.Fatalf("actual nuntius-dovecot hash mismatch: %v", err)
				}
				if good, err := Verify(stored, []byte("wrong")); err != nil || good {
					t.Fatal("wrong password accepted")
				}
				if _, err := run(t, "-t", stored, "-p", pw); err != nil {
					t.Fatal("Dovecot rejected own positive")
				}
				out, err := run(t, "-t", stored, "-p", "wrong")
				requireDovecotMismatch(t, out, err)
			})
		}
	}
	// Independently generated Go bounds are also verified by Dovecot, rather than
	// assuming the two implementations accept the same salt/parameter/input bounds.
	for _, scheme := range verifySchemes {
		for _, upper := range []bool{false, true} {
			t.Run(fmt.Sprintf("bounds/%s/upper%t", scheme, upper), func(t *testing.T) {
				size := MaxVerifyBytes
				if scheme == SchemeSHA256Crypt || scheme == SchemeSHA512Crypt {
					size = 511
				}
				pw := strings.Repeat("x", size)
				stored := generatedHash(t, scheme, []byte(pw), upper)
				if good, err := Verify(stored, []byte(pw)); err != nil || !good {
					t.Fatal("Go bound verification failed")
				}
				if _, err := run(t, "-t", stored, "-p", pw); err != nil {
					t.Fatal("Dovecot rejected supported input at an accepted parameter bound")
				}
				out, err := run(t, "-t", stored, "-p", "z"+pw[1:])
				requireDovecotMismatch(t, out, err)
			})
		}
	}

	// The pinned libxcrypt frontend accepts at most511 bytes. The independent
	// core vectors retain full Go1024-byte coverage and test actual known-valid
	// hashes here; an invalid *0 input is never substituted for those hashes.
	for _, v := range shaReferenceVectors(t) {
		t.Run(fmt.Sprintf("sha-reference/%s/bytes%d/rounds%d/salt%d", v.Scheme, v.Length, v.Rounds, v.SaltBytes), func(t *testing.T) {
			pw := strings.Repeat("a", v.Length)
			if good, err := Verify(v.Stored, []byte(pw)); err != nil || !good {
				t.Fatal("independent reference is not a valid Go hash")
			}
			out, err := run(t, "-t", v.Stored, "-p", pw)
			if v.Length <= 511 {
				if err != nil {
					t.Fatal("Dovecot rejected supported independent reference")
				}
				out, err := run(t, "-t", v.Stored, "-p", strings.Repeat("a", v.Length-1)+"b")
				requireDovecotMismatch(t, out, err)
			} else {
				requireDovecotMismatch(t, out, err)
			}
		})
	}
	for _, scheme := range []string{SchemeSHA256Crypt, SchemeSHA512Crypt} {
		t.Run("sha-implicit/"+scheme, func(t *testing.T) {
			pw := strings.Repeat("a", 511)
			stored, err := run(t, "-s", scheme, "-p", pw)
			if err != nil || strings.Contains(stored, "rounds=") {
				t.Fatal("implicit-round fixture was not generated")
			}
			if good, err := Verify(stored, []byte(pw)); err != nil || !good {
				t.Fatal("implicit-round image vector rejected")
			}
			if _, err := run(t, "-t", stored, "-p", pw); err != nil {
				t.Fatal("implicit image positive failed")
			}
			out, err := run(t, "-t", stored, "-p", pw[:510]+"b")
			requireDovecotMismatch(t, out, err)
		})
		for _, size := range []int{511, 512, 1024} {
			t.Run(fmt.Sprintf("sha-generation-limit/%s/bytes%d", scheme, size), func(t *testing.T) {
				pw := strings.Repeat("a", size)
				stored, err := run(t, "-s", scheme, "-r", "1000", "-p", pw)
				if err != nil {
					t.Fatal("generation command failed before checking its actual output")
				}
				if size == 511 {
					if good, err := Verify(stored, []byte(pw)); err != nil || !good {
						t.Fatal("511-byte generation failed")
					}
				} else if stored != "{"+scheme+"}*0" {
					t.Fatal("expected the measured generation error sentinel, not an exit-status-only success")
				}
			})
		}
	}
	t.Run("bcrypt-versions-boundary", func(t *testing.T) {
		pw := strings.Repeat("a", 72)
		stored, err := run(t, "-s", SchemeBlfCrypt, "-r", "4", "-p", pw)
		if err != nil {
			t.Fatal(err)
		}
		for _, version := range []string{"$2a$", "$2b$", "$2y$"} {
			h := strings.Replace(stored, "$2y$", version, 1)
			for _, candidate := range []string{pw, pw + "b", pw + strings.Repeat("c", 952)} {
				if good, err := Verify(h, []byte(candidate)); err != nil || !good {
					t.Fatal("Go bcrypt boundary mismatch")
				}
				if _, err := run(t, "-t", h, "-p", candidate); err != nil {
					t.Fatal("Dovecot bcrypt boundary mismatch")
				}
			}
			changed := pw[:71] + "z"
			out, err := run(t, "-t", h, "-p", changed)
			requireDovecotMismatch(t, out, err)
		}
	})
}

// A failed Docker start or OOM is not wrong-password evidence. Require the
// actual pinned doveadm password verification failure, following a positive.
func requireDovecotMismatch(t *testing.T, out string, err error) {
	t.Helper()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 75 || !strings.Contains(out, "Password mismatch") {
		t.Fatalf("expected actual password verification refusal, got %v: %s", err, out)
	}
}
