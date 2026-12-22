package gatebundle_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/pklnx/nuntius/internal/controlgate"
	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/pki/pkitest"
	"github.com/pklnx/nuntius/internal/store/storetest"
	"github.com/pklnx/nuntius/internal/testwait"
)

var recoveryNow = time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
var errInterrupted = errors.New("injected publication interruption")

func recoveryWriter(t *testing.T) (context.Context, *controlgate.Writer) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testwait.Limit(t))
	t.Cleanup(cancel)
	st := storetest.New(t)
	w := &controlgate.Writer{
		Store: st, Anchors: pkitest.NewKeys(t, recoveryNow.Add(-time.Hour)),
		Dir: t.TempDir(), Now: func() time.Time { return recoveryNow },
	}
	t.Cleanup(func() { gatebundle.SetWriteStepHook(nil) })
	return ctx, w
}

func freshWriter(w *controlgate.Writer) *controlgate.Writer {
	return &controlgate.Writer{Store: w.Store, Anchors: w.Anchors, Dir: w.Dir, Now: w.Now}
}

func readBundle(t *testing.T, dir string) *gatebundle.Bundle {
	t.Helper()
	b, err := gatebundle.Read(dir)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func sameIdentity(t *testing.T, before, after *gatebundle.Bundle) {
	t.Helper()
	a, err := x509.MarshalPKCS8PrivateKey(before.Key)
	if err != nil {
		t.Fatal(err)
	}
	b, err := x509.MarshalPKCS8PrivateKey(after.Key)
	if err != nil {
		t.Fatal(err)
	}
	if !before.Leaf().Equal(after.Leaf()) || !bytes.Equal(a, b) {
		t.Error("publication-only repair changed the leaf or key")
	}
}

func assertCompleteAndUnchanged(t *testing.T, ctx context.Context, w *controlgate.Writer) {
	t.Helper()
	if pending, err := gatebundle.NeedsPublication(w.Dir); err != nil || pending {
		t.Fatalf("publication remains incomplete: %v, %v", pending, err)
	}
	entries, err := os.ReadDir(w.Dir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("completed directory: %d entries, %v", len(entries), err)
	}
	var before []os.FileInfo
	for _, name := range []string{gatebundle.BundleFile, gatebundle.GenerationFile} {
		fi, err := os.Stat(filepath.Join(w.Dir, name))
		if err != nil {
			t.Fatal(err)
		}
		before = append(before, fi)
	}
	if err := freshWriter(w).Start(ctx); err != nil {
		t.Fatal(err)
	}
	if wrote, _, err := w.Reconcile(ctx); err != nil || wrote {
		t.Fatalf("unchanged reconcile wrote: %v, %v", wrote, err)
	}
	for i, name := range []string{gatebundle.BundleFile, gatebundle.GenerationFile} {
		fi, err := os.Stat(filepath.Join(w.Dir, name))
		if err != nil || !os.SameFile(before[i], fi) {
			t.Errorf("unchanged publication replaced %s: %v", name, err)
		}
	}
}

// Drive the real Write through every filesystem transition. In particular,
// bundle-renamed is before generation.tmp exists, and generation-written is
// before its rename. Fresh Writers have no memory of the interrupted call.
func TestWriterRecoversEveryPublicationStage(t *testing.T) {
	stages := []string{"marker-created", "marker-durable", "temporaries-removed", "bundle-written", "bundle-renamed", "generation-written", "generation-renamed", "publication-durable", "marker-removed"}
	for _, rewrite := range []bool{false, true} {
		kind := "first"
		if rewrite {
			kind = "rewrite"
		}
		for _, restart := range []bool{false, true} {
			retry := "same-writer"
			if restart {
				retry = "fresh-writer"
			}
			for _, stage := range stages {
				t.Run(kind+"/"+retry+"/"+stage, func(t *testing.T) {
					ctx, w := recoveryWriter(t)
					if rewrite {
						if err := w.Start(ctx); err != nil {
							t.Fatal(err)
						}
						if err := pki.Reissue(ctx, w.Store, w.Anchors, recoveryNow); err != nil {
							t.Fatal(err)
						}
					}
					var seen []string
					gatebundle.SetWriteStepHook(func(at string) error {
						seen = append(seen, at)
						_, err := os.Lstat(filepath.Join(w.Dir, "publication.pending"))
						if at == "marker-removed" {
							if !errors.Is(err, fs.ErrNotExist) {
								t.Fatal("completed publication retained its marker")
							}
						} else if err != nil {
							t.Fatalf("%s: publication lost its pending marker: %v", at, err)
						}
						if at == "bundle-renamed" {
							if _, err := os.Lstat(filepath.Join(w.Dir, gatebundle.GenerationFile+".tmp")); !errors.Is(err, fs.ErrNotExist) {
								t.Fatal("pre-generation-temp window not exercised")
							}
							g, err := gatebundle.ReadGeneration(w.Dir)
							if rewrite && (err != nil || g != 1) || !rewrite && !errors.Is(err, fs.ErrNotExist) {
								t.Fatalf("generation published before bundle: %d, %v", g, err)
							}
						}
						if at == stage {
							return errInterrupted
						}
						return nil
					})
					if err := w.Start(ctx); !errors.Is(err, errInterrupted) {
						t.Fatalf("did not stop at %s: %v", stage, err)
					}
					gatebundle.SetWriteStepHook(nil)
					if !slices.Equal(seen, stages[:slices.Index(stages, stage)+1]) {
						t.Fatalf("wrong publication order: %v", seen)
					}
					before, _ := gatebundle.Read(w.Dir)
					priorGen, genErr := gatebundle.ReadGeneration(w.Dir)
					if restart {
						w = freshWriter(w)
					}
					if err := w.Start(ctx); err != nil {
						t.Fatal(err)
					}
					after := readBundle(t, w.Dir)
					if before != nil {
						sameIdentity(t, before, after)
					}
					gen, err := gatebundle.ReadGeneration(w.Dir)
					if err != nil || genErr == nil && stage != "marker-removed" && gen <= priorGen {
						t.Fatalf("recovery generation %d after %d: %v", gen, priorGen, err)
					}
					lists, err := pki.CurrentLists(ctx, w.Store)
					if err != nil {
						t.Fatal(err)
					}
					for name, der := range after.Lists {
						if !bytes.Equal(der, lists[name].DER) {
							t.Errorf("recovery did not install current %s list", name)
						}
					}
					assertCompleteAndUnchanged(t, ctx, w)
				})
			}
		}
	}
}

// The first failed attempt has already installed current material. Failing
// again during early retry steps must not erase the only evidence of the
// still-unannounced bundle, even when no temporary file remains.
func TestWriterRetainsPendingAcrossFailedRetries(t *testing.T) {
	for _, retryStage := range []string{"marker-created", "marker-durable", "temporaries-removed", "bundle-written"} {
		t.Run(retryStage, func(t *testing.T) {
			ctx, w := recoveryWriter(t)
			if err := w.Start(ctx); err != nil {
				t.Fatal(err)
			}
			if err := pki.Reissue(ctx, w.Store, w.Anchors, recoveryNow); err != nil {
				t.Fatal(err)
			}
			for _, stop := range []string{"bundle-renamed", retryStage} {
				gatebundle.SetWriteStepHook(func(at string) error {
					if at == stop {
						return errInterrupted
					}
					return nil
				})
				if _, _, err := w.Reconcile(ctx); !errors.Is(err, errInterrupted) {
					t.Fatalf("retry did not stop at %s: %v", stop, err)
				}
				gatebundle.SetWriteStepHook(nil)
			}
			before := readBundle(t, w.Dir)
			if err := freshWriter(w).Start(ctx); err != nil {
				t.Fatal(err)
			}
			if gen, err := gatebundle.ReadGeneration(w.Dir); err != nil || gen != 2 {
				t.Fatalf("retried publication generation %d: %v", gen, err)
			}
			sameIdentity(t, before, readBundle(t, w.Dir))
			assertCompleteAndUnchanged(t, ctx, w)
		})
	}
}

// Also repair the directly detectable states admitted by the earlier writer:
// missing/invalid generation and stale generation with a leftover temporary.
// Legacy stale-but-valid/no-marker is indistinguishable from complete; the
// corrected write protocol prevents it, as the stage tests above demonstrate.
func TestWriterRepairsDetectableIncompletePublication(t *testing.T) {
	for _, state := range []string{"missing", "invalid", "generation-temp", "bundle-temp"} {
		t.Run(state, func(t *testing.T) {
			ctx, w := recoveryWriter(t)
			if err := w.Start(ctx); err != nil {
				t.Fatal(err)
			}
			before := readBundle(t, w.Dir)
			path := filepath.Join(w.Dir, gatebundle.GenerationFile)
			switch state {
			case "missing", "invalid":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if state == "invalid" {
					if err := os.WriteFile(path, []byte("invalid"), 0o444); err != nil {
						t.Fatal(err)
					}
				}
			default:
				if state == "bundle-temp" {
					path = filepath.Join(w.Dir, gatebundle.BundleFile)
				}
				if err := os.WriteFile(path+".tmp", []byte("partial"), 0o400); err != nil {
					t.Fatal(err)
				}
			}
			if err := freshWriter(w).Start(ctx); err != nil {
				t.Fatal(err)
			}
			if gen, err := gatebundle.ReadGeneration(w.Dir); err != nil || gen <= 1 {
				t.Fatalf("generation not repaired: %d, %v", gen, err)
			}
			sameIdentity(t, before, readBundle(t, w.Dir))
			assertCompleteAndUnchanged(t, ctx, w)
		})
	}
}

// Marker content is never opened on retry. Lstat and unlink must not follow
// links, block on FIFOs, or read arbitrary amounts of marker data.
func TestWriterPendingMarkerIsNeverRead(t *testing.T) {
	for _, kind := range []string{"symlink", "fifo", "large-file", "directory"} {
		t.Run(kind, func(t *testing.T) {
			ctx, w := recoveryWriter(t)
			if err := w.Start(ctx); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(t.TempDir(), "target")
			if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(w.Dir, "publication.pending")
			var err error
			switch kind {
			case "symlink":
				err = os.Symlink(target, path)
			case "fifo":
				err = syscall.Mkfifo(path, 0o600)
			case "large-file":
				err = os.WriteFile(path, bytes.Repeat([]byte("x"), 65<<10), 0o400)
			case "directory":
				err = os.Mkdir(path, 0o700)
			}
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- w.Start(ctx) }()
			select {
			case err := <-done:
				if kind == "directory" {
					if err == nil {
						t.Fatal("directory marker accepted as removable")
					}
					if _, err := os.Stat(path); err != nil {
						t.Fatal("directory marker was removed")
					}
				} else if err != nil {
					t.Fatal(err)
				} else {
					assertCompleteAndUnchanged(t, ctx, w)
				}
			case <-time.After(testwait.Limit(t)):
				t.Fatal("pending marker blocked publication")
			}
			if b, err := os.ReadFile(target); err != nil || string(b) != "keep" {
				t.Fatal("pending marker target changed")
			}
		})
	}
}
