// Command dovecot-reload-probe measures stock Dovecot reloads
// (pklnx/nuntius#37, part 1 of #2). scripts/dovecot-reload-test.sh builds it
// and runs it in fixture containers; it is never copied into a production
// image. Modes:
//
//   - pki: writes the synthetic public test CA, two server leaves and the
//     readable-but-invalid material of case M3e;
//   - driver: holds the IMAP, POP3 and LMTP sessions and talks to Dovecot
//     (greetings, doveadm HTTP API) on the fixture networks;
//   - sampler: reads one container's cgroup and its process list;
//   - ctl: sends one command to a driver or sampler and prints the answer;
//   - gate-status: waits until a gate's status socket shows a list;
//   - leaf: dials a store gate with a client leaf and reports the outcome.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

type settings struct {
	mode, socket, dir, state, cmd                      string
	edge, store, edgeGate, cgroupRoot, container, cert string
	key, ca, address, expect, bundle, serverName       string
	number                                             int
}

func main() {
	var s settings
	flag.StringVar(&s.mode, "mode", "", "pki, driver, sampler, ctl, gate-status, leaf")
	flag.StringVar(&s.socket, "socket", "/tmp/probe.sock", "control socket (driver, sampler, ctl)")
	flag.StringVar(&s.dir, "dir", "", "output directory (pki)")
	flag.StringVar(&s.state, "state", "/state", "fixture state directory (driver)")
	flag.StringVar(&s.cmd, "cmd", "", "JSON command (ctl)")
	flag.StringVar(&s.edge, "edge", "", "edge Dovecot IP (driver)")
	flag.StringVar(&s.store, "store", "", "store Dovecot IP (driver)")
	flag.StringVar(&s.edgeGate, "edge-gate", "", "edge gate private IP (driver, for the record)")
	flag.StringVar(&s.cgroupRoot, "cgroup-root", "/cg", "host cgroup2 mount (sampler)")
	flag.StringVar(&s.container, "container", "", "full container ID (sampler)")
	flag.StringVar(&s.cert, "cert", "", "client certificate (leaf)")
	flag.StringVar(&s.key, "key", "", "client key (leaf)")
	flag.StringVar(&s.ca, "ca", "", "server trust anchors (leaf)")
	flag.StringVar(&s.serverName, "server-name", "s1.store.nuntius.internal", "store gate name (leaf)")
	flag.StringVar(&s.address, "address", "", "host:port (leaf) or status socket (gate-status)")
	flag.StringVar(&s.expect, "expect", "", "refused or accepted (leaf)")
	flag.StringVar(&s.bundle, "bundle", "", "published bundle directory (gate-status)")
	flag.IntVar(&s.number, "number", 0, "expected list number (gate-status)")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch s.mode {
	case "pki":
		err = writePKI(s.dir)
	case "driver":
		var d *driver
		if d, err = newDriver(s); err == nil {
			err = serve(ctx, s.socket, d.handle)
		}
	case "sampler":
		var m *sampler
		if m, err = newSampler(s.cgroupRoot, s.container); err == nil {
			go m.run(ctx)
			err = serve(ctx, s.socket, m.handle)
		}
	case "ctl":
		os.Exit(ctl(s.socket, s.cmd))
	case "gate-status":
		err = waitGateStatus(ctx, s)
	case "leaf":
		err = leafCheck(ctx, s)
	default:
		err = fmt.Errorf("unknown mode %q", s.mode)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "dovecot-reload-probe: error:", err)
		os.Exit(1)
	}
}
