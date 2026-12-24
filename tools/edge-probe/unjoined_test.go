package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUnjoined(t *testing.T) {
	for content, ok := range map[string]bool{
		"": true,
		`{"server_id":0,"name":"mail-one","join_sent":false}`: true,
		`{"server_id":0,"name":"mail-one","join_sent":true}`:  false,
		`{"server_id":7,"name":"mail-one","join_sent":true}`:  false,
		`{`: false,
	} {
		dir := t.TempDir()
		if content != "" {
			if err := os.WriteFile(filepath.Join(dir, "identity.json"), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := unjoined(dir); (err == nil) != ok {
			t.Errorf("%q: %v", content, err)
		}
	}
}
