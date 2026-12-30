package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"slices"
	"strings"
	"testing"
)

// The examples of RFC 6376, 3.4.5.
func TestRelaxed(t *testing.T) {
	got := relaxed("A: X") + "|" + relaxed("B : Y\t"+"\tZ  ") + "|" + relaxedBody(" C \r\nD \t E\r\n\r\n\r\n") + "|" + relaxedBody("\r\n")
	if want := "a:X|b:Y Z| C\r\nD E\r\n|"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestVerify(t *testing.T) {
	made, err := keys("one", []string{"a.example.test", "b.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(made[0].PrivateKey))
	private, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	// Written out by hand, so that the program does not judge its own canonical form.
	body := sha256.Sum256([]byte("hello world\r\n"))
	head := "v=1; a=rsa-sha256; c=relaxed/relaxed; d=a.example.test; s=one; h=from:subject:from; bh=" + base64.StdEncoding.EncodeToString(body[:]) + "; b="
	sum := sha256.Sum256([]byte("from:x@a.example.test\r\nsubject:a test\r\ndkim-signature:" + head))
	raw, err := rsa.SignPKCS1v15(rand.Reader, private.(*rsa.PrivateKey), crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	b := base64.StdEncoding.EncodeToString(raw)
	mail := "DKIM-Signature: " + head + b[:70] + "\r\n\t" + b[70:] + "\r\nFrom:  x@a.example.test\r\nSubject: a\r\n  test\r\n\r\nhello   world \r\n\r\n"
	for _, c := range []struct{ name, mail, record, want string }{
		{"as signed", mail, made[0].Record, "a.example.test one good"},
		{"another key", mail, made[1].Record, "a.example.test one the header was changed, or another key"},
		{"another word", strings.Replace(mail, "hello", "Hello", 1), made[0].Record, "a.example.test one the body was changed"},
		{"another subject", strings.Replace(mail, "a\r\n", "b\r\n", 1), made[0].Record, "a.example.test one the header was changed, or another key"},
		{"a second From", "From: y@b.example.test\r\n" + mail, made[0].Record, "a.example.test one the header was changed, or another key"},
		{"no signature", mail[strings.Index(mail, "From:"):], made[0].Record, ""},
	} {
		got, err := verify([]byte(c.mail), c.record)
		if want := strings.Fields(c.want); err != nil || len(want) == 0 && len(got) != 0 || len(want) != 0 && !slices.Equal(got, []string{c.want}) {
			t.Errorf("%s: got %q, %v, want %q", c.name, got, err, c.want)
		}
	}
}
