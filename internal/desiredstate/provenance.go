package desiredstate

import (
	"bytes"
	"encoding/json"

	"github.com/pklnx/nuntius/internal/edgereplica"
	"github.com/pklnx/nuntius/internal/pki"
	"github.com/pklnx/nuntius/internal/store"
)

// A loaded keyring may not silently replace a published CA, including after a
// restore that reuses version numbers. Live rollover requires a prepared plan.
func validateAnchorContinuity(material publicMaterial, keys pki.AnchorKeys) error {
	if len(material.Trust) != len(pki.Anchors) {
		return ErrInvalid
	}
	seen := map[string]bool{}
	for _, tr := range material.Trust {
		anchor := keys.Anchor(pki.AnchorName(tr.Anchor))
		der, err := boundedDER(tr.AnchorDER, 4096)
		if err != nil || anchor == nil || seen[tr.Anchor] || !bytes.Equal(der, anchor.Cert.Raw) {
			return ErrInvalid
		}
		seen[tr.Anchor] = true
	}
	return nil
}

// verifyProjectionTrust compares the serialized output with the actual signing
// transaction's results. Re-labeling a different, still-valid CRL with this G
// passes consumer signature checks but must never pass producer validation.
// Bundle has already validated the complete wire object. Decode only its trust
// projection here, without allocating mailbox/user arrays a second time.
func verifyProjectionTrust(kind string, encoded []byte, g int64, lists []store.CRLRow, keys pki.AnchorKeys) error {
	if g <= 0 {
		return ErrInvalid
	}
	var trust []Trust
	switch kind {
	case "edge":
		var envelope struct {
			Generation uint64 `json:"generation"`
			Payload    struct {
				Role struct {
					StoreClientMaterial edgereplica.Material `json:"store_client_material"`
				} `json:"role"`
			} `json:"payload"`
		}
		if json.Unmarshal(encoded, &envelope) != nil || envelope.Generation != uint64(g) || envelope.Payload.Role.StoreClientMaterial.Generation != uint64(g) {
			return ErrInvalid
		}
		m := envelope.Payload.Role.StoreClientMaterial
		trust = []Trust{{Anchor: "store-client", AnchorDER: m.AnchorDER, CRLDER: m.CRLDER, Generation: g}}
	case "store", "filter":
		anchors := 2
		if kind == "filter" {
			anchors = 1
		}
		var envelope struct {
			Generation int64 `json:"generation"`
			Payload    struct {
				Trust []Trust `json:"trust"`
			} `json:"payload"`
		}
		if json.Unmarshal(encoded, &envelope) != nil || envelope.Generation != g || len(envelope.Payload.Trust) != anchors {
			return ErrInvalid
		}
		trust = envelope.Payload.Trust
	case "agent", "edge-dovecot", KindEdgeGate:
		var envelope TLSEnvelope
		var payload TLSPayload
		if json.Unmarshal(encoded, &envelope) != nil || json.Unmarshal(envelope.Payload, &payload) != nil || envelope.Generation != g || len(payload.Trust) != len(tlsAnchors[kind]) {
			return ErrInvalid
		}
		trust = payload.Trust
	default:
		return ErrInvalid
	}
	for _, t := range trust {
		anchor := keys.Anchor(pki.AnchorName(t.Anchor))
		a, err := boundedDER(t.AnchorDER, 4096)
		if err != nil || anchor == nil || t.Generation != g || !bytes.Equal(a, anchor.Cert.Raw) {
			return ErrInvalid
		}
		der, err := boundedDER(t.CRLDER, 32768)
		if err != nil {
			return err
		}
		found := false
		for _, list := range lists {
			if list.Anchor == t.Anchor && bytes.Equal(der, list.DER) {
				found = true
				break
			}
		}
		if !found {
			return ErrInvalid
		}
	}
	return nil
}
