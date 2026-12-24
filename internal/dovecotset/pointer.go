package dovecotset

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
)

// MaxSet bounds a set sequence number.
const MaxSet = 1<<53 - 1

// Mount is the fixed path at which the role's Dovecot mounts its volume read
// only (plan, design 13). nuntius.conf names set files under it.
func Mount(r Role) string {
	if r == Edge {
		return "/var/lib/nuntius/edge-dovecot"
	}
	return "/var/lib/nuntius/store-dovecot"
}

// Pointer is the content of nuntius.conf: the set it names, the doveadm API key
// and the marker T. The per-start token S is the compiled constant
// %{env:NUNTIUS_START} of the template, never a value.
type Pointer struct {
	Role   Role
	Set    uint64
	APIKey string
	Marker string
	// server: the set has a server.pem, and nuntius.conf names it. WritePointer
	// and Digest take it from the set, never from the caller.
	server bool
}

// NewAPIKey returns a fresh doveadm API key: 256 random bits in hex. It is
// written only into nuntius.conf (plan, design 1).
func NewAPIKey() (string, error) { return randomHex(32) }

// StartKey is the doveadm API key in the deployed dovecot.conf of both roles. It
// holds only while Dovecot has not loaded a nuntius.conf, so that the agent can
// ask a Dovecot that started before its first set to load it. It is no secret:
// the socket's directory admits only the agent.
var StartKey = strings.Repeat("0", 64)

// NewMarker returns a fresh marker T: 128 random bits in hex.
func NewMarker() (string, error) { return randomHex(16) }

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func isHex(s string, n int) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == n && hex.EncodeToString(b) == s
}

func (p Pointer) valid() bool {
	return (p.Role == Edge || p.Role == Store) && p.Set >= 1 && p.Set <= MaxSet && isHex(p.APIKey, 32) && isHex(p.Marker, 16)
}

func setName(seq uint64) string { return strconv.FormatUint(seq, 10) }

// String, GoString, LogValue and Format keep the API key out of every log
// line and error: only role, set and marker are printed.
func (p Pointer) String() string {
	return "dovecotset.Pointer{" + string(p.Role) + " set " + setName(p.Set) + " marker " + p.Marker + "}"
}

// GoString is String.
func (p Pointer) GoString() string { return p.String() }

// LogValue is String.
func (p Pointer) LogValue() slog.Value { return slog.StringValue(p.String()) }

// Format prints String for every verb, so %+v and %#v cannot reach the key.
func (p Pointer) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, p.String()) }

// render emits the closed template of the role (plan, design 2): global keys
// only, no filter block, no passdb or userdb; the store's one fixed
// crypt_global_private_key block. set and marker are rendered as given, so
// the digest can render them as fixed placeholders. server adds the edge's two
// lines for the public certificate; whether a port offers TLS at all is
// dovecot.conf's decision.
func render(r Role, set, key, marker string, server bool) []byte {
	dir := Mount(r) + "/sets/" + set + "/"
	var b bytes.Buffer
	b.WriteString("# Written by nuntius agent. Closed template; never edit.\n")
	if r == Edge {
		b.WriteString("ssl_client_cert_file = " + dir + "client.pem\n")
		b.WriteString("ssl_client_key_file = " + dir + "client.pem\n")
		b.WriteString("ssl_client_ca_file = " + dir + "trust.pem\n")
		if server {
			b.WriteString("ssl_server_cert_file = " + dir + serverName + "\n")
			b.WriteString("ssl_server_key_file = " + dir + serverName + "\n")
		}
	}
	b.WriteString("doveadm_api_key = " + key + "\n")
	b.WriteString("login_greeting = Nuntius ready " + marker + " %{env:NUNTIUS_START}\n")
	if r == Store {
		b.WriteString("crypt_global_public_key_file = " + dir + "mail-crypt-public.pem\n")
		b.WriteString("crypt_global_private_key main {\n")
		b.WriteString("  crypt_private_key_file = " + dir + "mail-crypt-private.pem\n")
		b.WriteString("}\n")
	}
	return b.Bytes()
}

// Render returns nuntius.conf for p.
func (p Pointer) Render() ([]byte, error) {
	if !p.valid() {
		return nil, ErrInvalid
	}
	return render(p.Role, setName(p.Set), p.APIKey, p.Marker, p.server), nil
}

// maxPointer bounds nuntius.conf.
const maxPointer = 2048

// ParsePointer reads back nuntius.conf (plan, design 1, N4: the API key is read
// back from here on agent start). Only an exact rendering of the closed
// template is accepted.
func ParsePointer(r Role, raw []byte) (Pointer, error) {
	if len(raw) > maxPointer {
		return Pointer{}, ErrInvalid
	}
	lines := bytes.Split(raw, []byte("\n"))
	value := func(prefix string) string {
		for _, l := range lines {
			if v, ok := bytes.CutPrefix(l, []byte(prefix)); ok {
				return string(v)
			}
		}
		return ""
	}
	var p Pointer
	p.Role = r
	p.APIKey = value("doveadm_api_key = ")
	greeting, ok := bytes.CutSuffix([]byte(value("login_greeting = Nuntius ready ")), []byte(" %{env:NUNTIUS_START}"))
	if !ok {
		return Pointer{}, ErrInvalid
	}
	p.Marker = string(greeting)
	first := "ssl_client_cert_file = "
	file := "/client.pem"
	if r == Store {
		first, file = "crypt_global_public_key_file = ", "/mail-crypt-public.pem"
	}
	set, ok := bytes.CutSuffix([]byte(value(first+Mount(r)+"/sets/")), []byte(file))
	if !ok {
		return Pointer{}, ErrInvalid
	}
	n, err := strconv.ParseUint(string(set), 10, 64)
	if err != nil || setName(n) != string(set) {
		return Pointer{}, ErrInvalid
	}
	p.Set = n
	p.server = r == Edge && value("ssl_server_cert_file = ") != ""
	want, err := p.Render()
	if err != nil || !bytes.Equal(want, raw) {
		return Pointer{}, ErrInvalid
	}
	return p, nil
}

// digestKey is the fixed placeholder for doveadm_api_key in the digest's
// rendering of nuntius.conf.
var digestKey = strings.Repeat("0", 64)

// Digest is the role's set digest (plan, design 3): SHA-256 over the role,
// every set file's name and canonical bytes and nuntius.conf rendered with a
// fixed set number, marker and API key. A new set number, marker or key alone
// never changes it, so it says whether Dovecot must reload. The key is left out
// on purpose: the reported digest carries no value derived from a secret, and
// a key change cannot be applied through the API anyway (the agent authenticates
// with the loaded key), so it needs no reload signal of its own.
func Digest(m Material, p Pointer) (string, error) {
	if m.Role != p.Role || !p.valid() {
		return "", ErrInvalid
	}
	m, err := m.canonical()
	if err != nil {
		return "", err
	}
	h := sha256.New()
	field := func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	field([]byte("nuntius-dovecot-set-v1"))
	field([]byte(p.Role))
	for _, f := range m.files() {
		field([]byte(f.name))
		field(f.data)
	}
	field(render(p.Role, "0", digestKey, strings.Repeat("0", 32), len(m.ServerPEM) != 0))
	return hex.EncodeToString(h.Sum(nil)), nil
}
