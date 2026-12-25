package dovecotset

import (
	"bytes"
	"errors"
	"io/fs"
	"slices"

	"github.com/pklnx/nuntius/internal/privatefile"
	"github.com/pklnx/nuntius/internal/vmail"
)

// The two nuntius.conf renderings of the flat writer before pklnx/nuntius#40
// (main at e997dd4, internal/agent/render.go: edge-config and store-config).
// Only a byte-identical file is the agent's own old file.
var oldRenderings = [][]byte{
	[]byte("# Agent material interface; service activation is incomplete.\nssl_client_cert_file = /var/lib/nuntius/edge-dovecot/client.pem\nssl_client_key_file = /var/lib/nuntius/edge-dovecot/client.pem\nssl_client_ca_file = /var/lib/nuntius/edge-dovecot/trust.pem\n"),
	[]byte("# Agent material interface; full mail policy belongs to role configuration.\nmail_uid = 1000\nmail_gid = 1000\n"),
}

// flatNames are the root files of the flat writer that the sets replace.
func flatNames(r Role) []string {
	n := []string{"trust.pem"}
	if r == Edge {
		n = append(n, "client.pem")
	} else {
		n = append(n, "mail-crypt-private.pem", "mail-crypt-public.pem")
	}
	for _, f := range slices.Clone(n) {
		n = append(n, f+".tmp")
	}
	return n
}

// MigrateFlat removes the flat writer's files from a role's volume (plan of
// pklnx/nuntius#40, design 11): edge client.pem and trust.pem, store
// mail-crypt-*.pem and trust.pem, their temporary files, and nuntius.conf only
// if it is byte for byte one of the two old renderings. users and master stay.
// Each removed file must be the agent's regular 0440 file; the removal is
// fsynced and idempotent. Any other root entry is ErrRefused. A volume without
// flat files is left unchanged.
func MigrateFlat(path string, r Role) error { return migrateFlat(path, r, vmail.ID) }

func migrateFlat(path string, r Role, group int) error {
	if r != Edge && r != Store {
		return refused("role "+string(r), nil)
	}
	d, err := privatefile.OpenGroup(path, group)
	if err != nil {
		return refused("open volume", err)
	}
	defer func() { _ = d.Close() }()
	allowed := append(rootNames(r), flatNames(r)...)
	if err := d.CheckNames(allowed); err != nil {
		return refused("volume entries", err)
	}
	// nuntius.conf first: a crash after it leaves only flat names that Open
	// refuses, so the next start migrates again; never a flat nuntius.conf
	// beside migrated material.
	raw, err := d.Read("nuntius.conf", maxPointer, fileMode)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return refused("read nuntius.conf", err)
	case slices.ContainsFunc(oldRenderings, func(o []byte) bool { return bytes.Equal(o, raw) }):
		if err := d.Remove("nuntius.conf", fileMode); err != nil {
			return refused("remove old nuntius.conf", err)
		}
	default:
		// Not an old rendering: it must be the closed template, or the
		// volume holds a foreign write and nothing is removed.
		if _, err := ParsePointer(r, raw); err != nil {
			return refused("nuntius.conf is neither a pointer nor an old rendering", err)
		}
	}
	for _, n := range flatNames(r) {
		if err := d.Remove(n, fileMode); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return refused("remove "+n, err)
		}
	}
	return nil
}
