package webapi

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 as all apps have it: HMAC-SHA-1
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"

	"rsc.io/qr"
)

// Codes from an app: RFC 6238 with SHA-1, 6 digits and steps of 30 seconds, which
// every app can do. A code counts in its own step and in the one before and after.
const (
	totpStep   = 30
	totpSecret = 20 // bytes
	totpIssuer = "Nuntius"
)

var base32Text = base32.StdEncoding.WithPadding(base32.NoPadding)

func newTOTPSecret() []byte {
	b := make([]byte, totpSecret)
	_, _ = rand.Read(b) // it never fails
	return b
}

// totpCode is the code of a time step (RFC 4226).
func totpCode(secret []byte, step int64) string {
	h := hmac.New(sha1.New, secret)
	_ = binary.Write(h, binary.BigEndian, step)
	sum := h.Sum(nil)
	at := sum[len(sum)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[at:])&0x7fffffff)%1e6)
}

// matchTOTP gives the step that code belongs to at the time now.
func matchTOTP(secret []byte, code string, now time.Time) (step int64, ok bool) {
	for s := now.Unix()/totpStep - 1; s <= now.Unix()/totpStep+1; s++ {
		if subtle.ConstantTimeCompare([]byte(totpCode(secret, s)), []byte(code)) == 1 {
			step, ok = s, true
		}
	}
	return step, ok
}

// isCode is the form of a code.
func isCode(s string) bool { return len(s) == 6 && strings.Trim(s, "0123456789") == "" }

// totpURI is what an app reads from the QR code. The name of the page tells two
// installations apart.
func totpURI(page, name string, secret []byte) string {
	return "otpauth://totp/" + url.PathEscape(totpIssuer+":"+name+"@"+page) + "?secret=" + base32Text.EncodeToString(secret) + "&issuer=" + totpIssuer
}

// qrRows is the QR code of text, a row in each string: 1 is black. The page draws
// it, so it needs no image from elsewhere.
func qrRows(text string) ([]string, error) {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return nil, fmt.Errorf("QR code: %w", err)
	}
	rows := make([]string, code.Size)
	for y := range rows {
		row := make([]byte, code.Size)
		for x := range row {
			row[x] = '0'
			if code.Black(x, y) {
				row[x] = '1'
			}
		}
		rows[y] = string(row)
	}
	return rows, nil
}
