package desiredstate

import (
	"crypto/x509"

	"github.com/pklnx/nuntius/internal/gatebundle"
	"github.com/pklnx/nuntius/internal/pki"
)

// validateStoreGateSize follows the role/chain/list validation in ValidateStore.
// A not-yet-issued gate has no bundle to write. Once its certificate exists,
// validate the actual eventual PEM size before the publisher commits G, without
// possessing or generating the agent's private key under the publication lock.
func validateStoreGateSize(certs []Certificate, trust []Trust) error {
	for _, cert := range certs {
		if cert.Purpose != "gate" {
			continue
		}
		der, err := boundedDER(cert.LeafDER, 4096)
		if err != nil {
			return ErrInvalid
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			return ErrInvalid
		}
		b := &gatebundle.Bundle{Anchors: map[pki.AnchorName]*x509.Certificate{}, Lists: map[pki.AnchorName][]byte{}}
		for _, tr := range trust {
			der, err := boundedDER(tr.AnchorDER, 4096)
			if err != nil {
				return ErrInvalid
			}
			anchor, err := x509.ParseCertificate(der)
			if err != nil {
				return ErrInvalid
			}
			list, err := boundedDER(tr.CRLDER, 32768)
			if err != nil {
				return ErrInvalid
			}
			name := pki.AnchorName(tr.Anchor)
			b.Anchors[name], b.Lists[name] = anchor, list
		}
		b.Chain = []*x509.Certificate{leaf, b.Anchors[pki.AnchorService]}
		if gatebundle.CheckPublicSize(b) != nil {
			return ErrInvalid
		}
	}
	return nil
}
