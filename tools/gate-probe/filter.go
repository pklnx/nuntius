package main

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"

	"github.com/pklnx/nuntius/internal/gate"
	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/pki"
)

// filterMaterial gives a filter gate and an edge gate their material, as the agent
// will: a new anchor, a certificate for each, and the way from one to the other. The
// keys are only in the two directories.
func filterMaterial(s settings) error {
	ip, e := netip.ParseAddr(s.address)
	if e != nil {
		return fmt.Errorf("the filter gate's address must be an IP address")
	}
	now := time.Now()
	id := make([]byte, 16)
	if _, e = rand.Read(id); e != nil {
		return e
	}
	service, e := pki.NewAnchor(pki.AnchorService, id, now)
	if e != nil {
		return e
	}
	list, e := pki.CreateCRL(service, 1, nil, now)
	if e != nil {
		return e
	}
	bundle := func(l pki.Leaf, e error) (*gatebundle.Bundle, error) {
		if e != nil {
			return nil, e
		}
		c, k, e := issue(service, l, now)
		if e != nil {
			return nil, e
		}
		return &gatebundle.Bundle{
			Chain: []*x509.Certificate{c, service.Cert}, Key: k,
			Anchors: map[pki.AnchorName]*x509.Certificate{pki.AnchorService: service.Cert},
			Lists:   map[pki.AnchorName][]byte{pki.AnchorService: list},
		}, nil
	}
	filter, e := bundle(pki.GateLeaf(pki.RoleFilter, "one", 1))
	if e != nil {
		return e
	}
	if _, e = gatebundle.Write(s.store, filter); e != nil {
		return e
	}
	edge, e := bundle(pki.ClientLeaf(pki.PurposeEdge, 2))
	if e != nil {
		return e
	}
	pem, e := gatebundle.EncodeClient(edge)
	if e != nil {
		return e
	}
	raw, e := json.Marshal(map[string]any{"version": 2, "listeners": []any{}, "filter": map[string]any{
		"bundle": string(pem),
		"gates":  []map[string]string{{"name": filter.Leaf().DNSNames[0], "remote": netip.AddrPortFrom(ip, gate.PortFilter).String()}},
	}})
	if e != nil {
		return e
	}
	if e = atomicFile(s.edge, gate.EgressFileName, raw, 0400); e != nil {
		return e
	}
	return atomicFile(s.edge, "generation", []byte("1\n"), 0444)
}
