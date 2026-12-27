// Command gate-probe supplies bounded, synthetic Compose integration fixtures.
// It is built only by compose-test and never copied into a production image.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"
)

type settings struct {
	mode, state, store, edge, control, address, network, matrix, phase string
	server, user                                                       string
	count                                                              int
	pop3, lmtp, spare                                                  int
}

func main() {
	var s settings
	flag.StringVar(&s.mode, "mode", "", "init, publish, filter-material, matrix, tls, hold, load, protocol, store, peer, slow")
	flag.StringVar(&s.state, "state", "/state", "synthetic fixture directory")
	flag.StringVar(&s.store, "store", "/store", "store (or filter) material directory")
	flag.StringVar(&s.edge, "edge", "/edge", "edge material directory")
	flag.StringVar(&s.control, "control", "/control", "control material directory")
	flag.StringVar(&s.address, "address", "", "target IP literal or host:port")
	flag.StringVar(&s.network, "network", "", "probe network")
	flag.StringVar(&s.matrix, "matrix", "", "JSON network matrix")
	flag.StringVar(&s.phase, "phase", "1", "generation, protocol, or load mode")
	flag.StringVar(&s.server, "server", "", "peer: the name in the gate's certificate")
	flag.StringVar(&s.user, "user", "", "slow: the mailbox")
	flag.IntVar(&s.count, "count", 200, "load session count (IMAP)")
	flag.IntVar(&s.pop3, "pop3", 0, "load: further POP3 sessions")
	flag.IntVar(&s.lmtp, "lmtp", 0, "load: further LMTP sessions")
	flag.IntVar(&s.spare, "spare", 0, "load: further connections that do not log in")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	var err error
	switch s.mode {
	case "primitives":
		err = primitivesProbe(s)
	case "status-denied":
		err = statusDenied(ctx, s)
	case "status":
		err = statusProbe(ctx, s)
	case "init":
		err = initialize(s)
	case "filter-material":
		err = filterMaterial(s)
	case "publish":
		err = publish(s)
	case "matrix":
		err = networkMatrix(ctx, s)
	case "tls":
		err = tlsMatrix(ctx, s)
	case "hold":
		err = hold(ctx, s)
	case "load":
		err = load(ctx, s)
	case "backend":
		err = echoBackend(ctx, s)
	case "raw-load":
		err = rawLoad(ctx, s)
	case "check":
		err = checkTLS(ctx, s)
	case "peer":
		err = peer(ctx, s)
	case "slow":
		err = slowClients(ctx, s)
	case "seed":
		err = seed(ctx, s)
	case "store":
		err = storeProbe(ctx, s)
	case "protocol":
		err = protocol(ctx, s)
	default:
		err = fmt.Errorf("unknown probe mode %q", s.mode)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL gate-probe:", err)
		os.Exit(1)
	}
}
