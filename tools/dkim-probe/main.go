// Command dkim-probe checks DKIM signatures for the tests, with nothing but Go's standard
// library: an own reading of RFC 6376, so that rspamd does not judge its own work. It is
// never part of an image.
//
//	dkim-probe keys <selector> <domain>...   makes a key for each domain and prints JSON
//	dkim-probe verify <DNS record>           reads a mail; prints one line for each signature
package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

type key struct {
	Domain     string `json:"domain"`
	Selector   string `json:"selector"`
	PrivateKey string `json:"private_key"`
	Record     string `json:"record"`
}

func keys(selector string, domains []string) ([]key, error) {
	out := make([]key, 0, len(domains))
	for _, d := range domains {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, err
		}
		private, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return nil, err
		}
		public, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
		if err != nil {
			return nil, err
		}
		out = append(out, key{d, selector, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})),
			"v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(public)})
	}
	return out, nil
}

var (
	fold      = regexp.MustCompile(`\r\n([ \t])`)
	blanks    = regexp.MustCompile(`[ \t]+`)
	anyBlank  = regexp.MustCompile(`\s`)
	signature = regexp.MustCompile(`(^|[;:\s])b=[^;]*`)
)

func tags(text string) map[string]string {
	out := map[string]string{}
	for _, t := range strings.Split(text, ";") {
		name, value, _ := strings.Cut(t, "=")
		out[strings.TrimSpace(name)] = anyBlank.ReplaceAllString(value, "")
	}
	return out
}

func headerName(line string) string {
	name, _, _ := strings.Cut(line, ":")
	return strings.ToLower(strings.TrimRight(name, " \t"))
}

// relaxed is the header canonicalization of RFC 6376, 3.4.2, of an unfolded line.
func relaxed(line string) string {
	_, value, _ := strings.Cut(line, ":")
	return headerName(line) + ":" + strings.Trim(blanks.ReplaceAllString(value, " "), " ")
}

// relaxedBody is the body canonicalization of RFC 6376, 3.4.4.
func relaxedBody(body string) string {
	lines := strings.Split(body, "\r\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(blanks.ReplaceAllString(l, " "), " ")
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\r\n") + "\r\n"
}

// check says what is wrong with one signature, "" if it is good. It wants what
// Nuntius makes, not all that RFC 6376 allows.
func check(line string, lines []string, body string, public *rsa.PublicKey) string {
	_, value, _ := strings.Cut(line, ":")
	t := tags(value)
	if t["v"] != "1" || t["a"] != "rsa-sha256" || t["c"] != "relaxed/relaxed" {
		return "not rsa-sha256 and relaxed/relaxed"
	}
	if _, short := t["l"]; short {
		return "only a part of the body is signed"
	}
	sum := sha256.Sum256([]byte(relaxedBody(body)))
	if t["bh"] != base64.StdEncoding.EncodeToString(sum[:]) {
		return "the body was changed"
	}
	// A name can stand there more often than the mail has it: then nobody can add one.
	used, text := map[string]int{}, ""
	for name := range strings.SplitSeq(strings.ToLower(t["h"]), ":") {
		n := 0
		for i := len(lines) - 1; i >= 0; i-- {
			if headerName(lines[i]) != name {
				continue
			}
			if n == used[name] {
				text += relaxed(lines[i]) + "\r\n"
				break
			}
			n++
		}
		used[name]++
	}
	if used["from"] != 2 {
		return fmt.Sprintf("From is signed %d times, want 2", used["from"])
	}
	text += signature.ReplaceAllString(relaxed(line), "${1}b=")
	sum = sha256.Sum256([]byte(text))
	raw, err := base64.StdEncoding.DecodeString(t["b"])
	if err != nil || rsa.VerifyPKCS1v15(public, crypto.SHA256, sum[:], raw) != nil {
		return "the header was changed, or another key"
	}
	return ""
}

// verify returns one line for each signature: its domain, its selector and "good" or
// what is wrong.
func verify(mail []byte, record string) ([]string, error) {
	der, err := base64.StdEncoding.DecodeString(tags(record)["p"])
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	public, ok := parsed.(*rsa.PublicKey)
	head, body, found := bytes.Cut(mail, []byte("\r\n\r\n"))
	if !ok || !found {
		return nil, errors.New("no RSA key, or no mail")
	}
	lines, out := strings.Split(fold.ReplaceAllString(string(head), "$1"), "\r\n"), []string{}
	for _, l := range lines {
		if headerName(l) != "dkim-signature" {
			continue
		}
		_, value, _ := strings.Cut(l, ":")
		result := check(l, lines, string(body), public)
		if result == "" {
			result = "good"
		}
		out = append(out, tags(value)["d"]+" "+tags(value)["s"]+" "+result)
	}
	return out, nil
}

func run(args []string) error {
	switch {
	case len(args) > 2 && args[0] == "keys":
		made, err := keys(args[1], args[2:])
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(made) // #nosec G117 -- keys for one run of a test
	case len(args) == 2 && args[0] == "verify":
		mail, err := io.ReadAll(os.Stdin)
		if err != nil {
			return err
		}
		found, err := verify(mail, args[1])
		for _, l := range found {
			fmt.Println(l)
		}
		return err
	}
	return errors.New("usage: dkim-probe keys <selector> <domain>... | verify <DNS record>")
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
