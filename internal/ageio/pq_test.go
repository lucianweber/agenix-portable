package ageio

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"filippo.io/age"
)

func TestPQMultipleRecipients(t *testing.T) {
	a, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	b, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	var ciphertext bytes.Buffer
	if err := Encrypt(context.Background(), &ciphertext, strings.NewReader("both"), []string{a.Recipient().String(), b.Recipient().String()}, false); err != nil {
		t.Fatal(err)
	}
	for _, id := range []age.Identity{a, b} {
		r, err := age.Decrypt(bytes.NewReader(ciphertext.Bytes()), id)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		if string(plain) != "both" {
			t.Fatal("wrong plaintext")
		}
	}
	ssh, _ := testSSHIdentity(t)
	var dst bytes.Buffer
	if err := Encrypt(context.Background(), &dst, strings.NewReader("secret"), []string{a.Recipient().String(), ssh}, true); err == nil {
		t.Fatal("mixed recipients accepted")
	}
	if dst.Len() != 0 {
		t.Fatal("wrote ciphertext before validating recipients")
	}
	legacy, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	if err := Encrypt(context.Background(), io.Discard, strings.NewReader("secret"), []string{legacy.Recipient().String()}, false); err == nil {
		t.Fatal("legacy recipient accepted")
	}
}
